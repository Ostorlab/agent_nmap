"""Scan a domain name on the open ports of each of its IPs, discovered once per IP and cached in redis.

The open ports of an IP do not depend on the name used to reach it, so a ports-only scan runs once per IP.
The service scan runs for every domain on those ports; with service scan reuse on, the service scan of an IP
is cached for 7 days when its result does not depend on the domain name.

An IP asset whose web port services are not identified is scanned in the same two steps (see `scan_ip`).
"""

import dataclasses
import ipaddress
import json
import logging
import socket
import subprocess
from typing import Any

from ostorlab.agent.mixins import agent_persist_mixin as persist_mixin

from agent import generators
from agent import nmap_options
from agent import nmap_wrapper
from agent import result_parser

logger = logging.getLogger(__name__)

# Redis hash mapping an IP to its comma separated open ports.
OPEN_PORTS_CACHE_KEY = b"agent_nmap_ip_open_ports"

# Prefix of the redis key holding the service scan of an IP on a set of open ports.
SERVICE_SCAN_CACHE_KEY_PREFIX = "agent_nmap_ip_service_scan"
# Scripts whose output does not depend on the domain name: banner reads what a plain TCP service sends first.
DOMAIN_INDEPENDENT_SCRIPTS = {"banner"}
CACHED_SERVICE_SCAN_FIELDS = {"domain_name", "scan_results", "normal_results"}
NORMAL_OUTPUT_REPORT_PREFIX = "Nmap scan report for "
NORMAL_OUTPUT_COMMAND_PREFIX = "# Nmap "

# Nmap reads /etc/hosts before querying DNS.
# Pinning the domain there makes nmap scan the same IP whose open ports were cached.
HOSTS_FILE_PATH = "/etc/hosts"
HOSTS_FILE_ENTRY_MARKER = "# agent_nmap"

# A resolver doing DNS64 answers with IPv4 addresses translated into these NAT64 prefixes.
NAT64_NETWORKS = (
    ipaddress.ip_network("64:ff9b::/96"),
    ipaddress.ip_network("64:ff9b:1::/48"),
)


def scan_domain(
    domain_name: str,
    options: nmap_options.NmapOptions,
    persist: persist_mixin.AgentPersistMixin,
    reuse_service_scan: bool = False,
    reuse_tls_service_scan: bool = False,
    identify_web_port_services: bool = True,
) -> tuple[dict[str, Any], str] | None:
    """Scan a domain name on the open ports of each of its IPv4 and IPv6 addresses.

    Args:
        domain_name: Domain name to scan.
        options: Options of the scan; the ports-only discovery is derived from them.
        persist: Redis storage holding the open ports and service scan caches.
        reuse_service_scan: Reuse the cached service scan of an IP for the other domains on that IP.
        reuse_tls_service_scan: With reuse_service_scan, also reuse the service scan of IPs with TLS ports.
        identify_web_port_services: Run version detection and scripts on the web ports; when False, they get a
            ports-only scan and are named http or https.

    Returns:
        The XML and normal scan results of all its IPs, or None when the domain can not be
        resolved or none of its IPs has open ports.

    Raises:
        subprocess.CalledProcessError: an nmap command failed and no IP was scanned.
        nmap_wrapper.Error: the open ports of an IP could not be discovered and no IP was scanned.
    """
    ips = resolve_ips(domain_name=domain_name)
    if len(ips) == 0:
        logger.info("could not resolve %s, skipping it", domain_name)
        return None
    results: list[tuple[dict[str, Any], str]] = []
    errors: list[subprocess.CalledProcessError | nmap_wrapper.Error] = []
    for ip in ips:
        try:
            result = _scan_domain_on_ip(
                domain_name=domain_name,
                ip=ip,
                options=options,
                persist=persist,
                reuse_service_scan=reuse_service_scan,
                reuse_tls_service_scan=reuse_tls_service_scan,
                identify_web_port_services=identify_web_port_services,
            )
        except (subprocess.CalledProcessError, nmap_wrapper.Error) as e:
            logger.warning("could not scan %s on %s: %s", domain_name, ip, e)
            errors.append(e)
            continue
        if result is not None:
            results.append(result)
    if len(results) == 0:
        if len(errors) > 0:
            raise errors[0]
        return None
    return merge_results(results=results)


def scan_ip(
    ip: str, mask: int, options: nmap_options.NmapOptions
) -> tuple[dict[str, Any], str]:
    """Scan one IP without identifying the services of its web ports.

    A ports-only scan, keeping OS detection, finds the open ports; a service scan then runs on the open ports
    other than the web ports, which are named http or https.

    Args:
        ip: IP address to scan.
        mask: Mask of the single address, 32 for IPv4 or 128 for IPv6.
        options: Options of the scan; the ports-only scan is derived from them.

    Returns:
        The XML and normal results of the ports-only scan, with the entries of the service scan in place of
        the ports it covered; only the ports-only scan when the service scan fails.

    Raises:
        nmap_wrapper.NoRouteError: nmap has no route to the IP.
    """
    discovery_options = dataclasses.replace(
        nmap_options.get_port_discovery_options(options=options),
        os_detection=options.os_detection,
    )
    scan_results, normal_results = nmap_wrapper.NmapWrapper(
        options=discovery_options
    ).scan_hosts(hosts=ip, mask=mask)
    other_ports = [
        port
        for port in result_parser.get_open_ports(scan_results=scan_results)
        if port not in nmap_options.WEB_PORTS
    ]
    if len(other_ports) > 0:
        logger.info(
            "scanning the services of %s on ports %s", ip, ",".join(other_ports)
        )
        for service_options in nmap_options.get_open_ports_scans_options(
            options=dataclasses.replace(options, os_detection=False),
            open_ports=other_ports,
        ):
            service_result = _scan_ip_services(
                ip=ip, mask=mask, options=service_options
            )
            if service_result is not None:
                service_results, service_normal_results = service_result
                _replace_ports(
                    scan_results=scan_results, service_results=service_results
                )
                normal_results = "\n".join(
                    normal
                    for normal in (normal_results, service_normal_results)
                    if normal != ""
                )
    _name_web_port_services(scan_results=scan_results)
    return scan_results, normal_results


def _scan_ip_services(
    ip: str, mask: int, options: nmap_options.NmapOptions
) -> tuple[dict[str, Any], str] | None:
    """Run the service scan of an IP, None when it fails, cannot be parsed or reports no host."""
    try:
        service_result = nmap_wrapper.NmapWrapper(options=options).scan_hosts(
            hosts=ip, mask=mask
        )
    except (subprocess.CalledProcessError, nmap_wrapper.NoRouteError) as e:
        logger.warning(
            "could not scan the services of %s, keeping its ports-only scan: %s", ip, e
        )
        return None
    if service_result[0].get("nmaprun") is None:
        logger.warning(
            "could not parse the service scan of %s, keeping its ports-only scan", ip
        )
        return None
    if len(_hosts(scan_results=service_result[0])) == 0:
        logger.warning(
            "the service scan of %s reported no host, keeping its ports-only scan", ip
        )
        return None
    return service_result


def _replace_ports(
    scan_results: dict[str, Any], service_results: dict[str, Any]
) -> None:
    """Put the port entries and host scripts of the service scan in place of those of the ports-only scan."""
    service_hosts = _hosts(scan_results=service_results)
    if len(service_hosts) == 0:
        return
    service_host = service_hosts[0]
    service_ports = {
        port.get("@portid"): port
        for port in _as_list((service_host.get("ports") or {}).get("port"))
    }
    for host in _hosts(scan_results=scan_results):
        ports = host.get("ports")
        if isinstance(ports, dict):
            ports["port"] = [
                service_ports.get(port.get("@portid"), port)
                for port in _as_list(ports.get("port"))
            ]
        if service_host.get("hostscript") is not None:
            host["hostscript"] = service_host["hostscript"]


def _scan_domain_on_ip(
    domain_name: str,
    ip: str,
    options: nmap_options.NmapOptions,
    persist: persist_mixin.AgentPersistMixin,
    reuse_service_scan: bool,
    reuse_tls_service_scan: bool,
    identify_web_port_services: bool,
) -> tuple[dict[str, Any], str] | None:
    """Scan a domain name pinned to one of its IPs, on the open ports of that IP."""
    open_ports = get_open_ports(ip=ip, options=options, persist=persist)
    if len(open_ports) == 0:
        logger.info("no open ports on %s (%s), skipping service scan", ip, domain_name)
        return None
    cache_key = f"{SERVICE_SCAN_CACHE_KEY_PREFIX}:{ip}:{','.join(open_ports)}"
    is_cacheable = (
        reuse_service_scan is True
        and _are_options_domain_independent(options=options) is True
    )
    if is_cacheable is True:
        cached_result = _get_cached_service_scan(
            persist=persist, cache_key=cache_key, ip=ip, domain_name=domain_name
        )
        if cached_result is not None:
            logger.info("service scan of %s reused for %s", ip, domain_name)
            return cached_result
    scans_options = _get_service_scans_options(
        options=options,
        open_ports=open_ports,
        identify_web_port_services=identify_web_port_services,
    )
    results: list[tuple[dict[str, Any], str]] = []
    add_hosts_entry(ip=ip, domain_name=domain_name)
    try:
        for scan_options in scans_options:
            logger.info(
                "scanning domain %s on %s with options %s",
                domain_name,
                ip,
                scan_options,
            )
            results.append(
                nmap_wrapper.NmapWrapper(options=scan_options).scan_domain(
                    domain_name=domain_name,
                    is_ipv6=ipaddress.ip_address(address=ip).version == 6,
                )
            )
    finally:
        remove_hosts_entry(ip=ip, domain_name=domain_name)
    result = results[0] if len(results) == 1 else merge_results(results=results)
    if identify_web_port_services is False:
        _name_web_port_services(scan_results=result[0])
    if is_cacheable is True and _is_result_reusable(
        scan_results=result[0], reuse_tls_service_scan=reuse_tls_service_scan
    ):
        _cache_service_scan(
            persist=persist, cache_key=cache_key, domain_name=domain_name, result=result
        )
    return result


def _get_service_scans_options(
    options: nmap_options.NmapOptions,
    open_ports: list[str],
    identify_web_port_services: bool,
) -> list[nmap_options.NmapOptions]:
    """The options of the scans covering the open ports of an IP.

    One service scan of all the open ports, or, when the services of the web ports are not identified, a ports-only
    scan of the web ports and a service scan of the other ports.
    """
    if identify_web_port_services is True:
        return nmap_options.get_open_ports_scans_options(
            options=options, open_ports=open_ports
        )
    web_ports = [port for port in open_ports if port in nmap_options.WEB_PORTS]
    other_ports = [port for port in open_ports if port not in nmap_options.WEB_PORTS]
    scans_options: list[nmap_options.NmapOptions] = []
    if len(web_ports) > 0:
        scans_options.extend(
            nmap_options.get_open_ports_scans_options(
                options=nmap_options.get_port_discovery_options(options=options),
                open_ports=web_ports,
            )
        )
    if len(other_ports) > 0:
        scans_options.extend(
            nmap_options.get_open_ports_scans_options(
                options=options, open_ports=other_ports
            )
        )
    return scans_options


def _name_web_port_services(scan_results: dict[str, Any]) -> None:
    """Name the services of the web ports http or https, instead of the name nmap gives their port number."""
    for host in _hosts(scan_results=scan_results):
        for port in _as_list((host.get("ports") or {}).get("port")):
            service_name = nmap_options.WEB_PORT_SERVICE_NAMES.get(port.get("@portid"))
            if service_name is None:
                continue
            service = port.get("service")
            if isinstance(service, dict) is False:
                service = {}
            port["service"] = {**service, "@name": service_name}


def _are_options_domain_independent(options: nmap_options.NmapOptions) -> bool:
    """Whether the scripts of the scan send nothing depending on the domain name, like a Host header."""
    if options.script_default is True:
        return False
    return set(options.scripts or []) <= DOMAIN_INDEPENDENT_SCRIPTS


def _is_result_reusable(
    scan_results: dict[str, Any], reuse_tls_service_scan: bool
) -> bool:
    """Whether a result has ports and, unless TLS reuse is on, only identified non-TLS services."""
    ports = [
        port
        for host in _hosts(scan_results=scan_results)
        for port in _as_list((host.get("ports") or {}).get("port"))
    ]
    if len(ports) == 0:
        return False
    if reuse_tls_service_scan is True:
        return True
    return all(
        isinstance(port.get("service"), dict)
        and port["service"].get("@tunnel") != generators.TLS_TUNNEL
        for port in ports
    )


def _cache_service_scan(
    persist: persist_mixin.AgentPersistMixin,
    cache_key: str,
    domain_name: str,
    result: tuple[dict[str, Any], str],
) -> None:
    """Store the service scan of an IP with the domain it was run for, for 7 days."""
    scan_results, normal_results = result
    value = json.dumps(
        {
            "domain_name": domain_name,
            "scan_results": scan_results,
            "normal_results": normal_results,
        }
    )
    persist.add(key=cache_key, value=value.encode())
    logger.info("service scan cached under %s", cache_key)


def _get_cached_service_scan(
    persist: persist_mixin.AgentPersistMixin,
    cache_key: str,
    ip: str,
    domain_name: str,
) -> tuple[dict[str, Any], str] | None:
    """Return the cached service scan of an IP, rewritten as if run for the domain name."""
    value = persist.get(key=cache_key)
    if value is None:
        return None
    try:
        cached = json.loads(value)
    except json.JSONDecodeError as e:
        logger.warning("could not read the cached service scan %s: %s", cache_key, e)
        return None
    if (
        isinstance(cached, dict) is False
        or CACHED_SERVICE_SCAN_FIELDS.issubset(cached.keys()) is False
    ):
        logger.warning("cached service scan %s is incomplete", cache_key)
        return None
    scanned_domain = cached["domain_name"]
    scan_results: dict[str, Any] = cached["scan_results"]
    nmaprun = scan_results.get("nmaprun") or {}
    nmaprun["@args"] = _replace_target(
        text=nmaprun.get("@args", ""), scanned=scanned_domain, target=domain_name
    )
    for host in _hosts(scan_results=scan_results):
        for hostname in _as_list((host.get("hostnames") or {}).get("hostname")):
            if hostname.get("@name") == scanned_domain:
                hostname["@name"] = domain_name
    normal_lines = []
    for line in str(cached["normal_results"]).split("\n"):
        if line == f"{NORMAL_OUTPUT_REPORT_PREFIX}{scanned_domain} ({ip})":
            line = f"{NORMAL_OUTPUT_REPORT_PREFIX}{domain_name} ({ip})"
        elif line.startswith(NORMAL_OUTPUT_COMMAND_PREFIX) is True:
            line = _replace_target(
                text=line, scanned=scanned_domain, target=domain_name
            )
        normal_lines.append(line)
    return scan_results, "\n".join(normal_lines)


def _replace_target(text: str, scanned: str, target: str) -> str:
    """Replace the scan target ending an nmap command line."""
    if text.endswith(f" {scanned}") is False:
        return text
    return f"{text[: -len(scanned)]}{target}"


def _hosts(scan_results: dict[str, Any]) -> list[dict[str, Any]]:
    """The hosts of an nmap result."""
    return _as_list((scan_results.get("nmaprun") or {}).get("host"))


def _as_list(value: Any) -> list[Any]:
    """The entries of an nmap XML element, which is a dict for one entry and empty for none."""
    if isinstance(value, dict):
        return [value]
    if isinstance(value, list):
        return value
    return []


def merge_results(
    results: list[tuple[dict[str, Any], str]],
) -> tuple[dict[str, Any], str]:
    """Merge the results of several nmap runs into one holding the hosts of all of them.

    Args:
        results: parsed xml output and normal output of each run.

    Returns:
        the merged parsed xml output and the normal outputs joined.
    """
    merged: dict[str, Any] = {}
    hosts: list[dict[str, Any]] = []
    for scan_results, _ in results:
        nmaprun = scan_results.get("nmaprun")
        if nmaprun is None:
            continue
        if len(merged) == 0:
            merged = {"nmaprun": dict(nmaprun)}
            merged["nmaprun"].pop("host", None)
        run_hosts = nmaprun.get("host", [])
        hosts.extend([run_hosts] if isinstance(run_hosts, dict) else run_hosts)
    if len(hosts) > 0:
        merged["nmaprun"]["host"] = hosts
    normal_results = "\n".join(normal for _, normal in results if normal != "")
    return merged, normal_results


def get_open_ports(
    ip: str,
    options: nmap_options.NmapOptions,
    persist: persist_mixin.AgentPersistMixin,
) -> list[str]:
    """Return the open ports of an IP, from the redis cache or with a ports-only scan."""
    cached_ports = persist.hash_get(hash_name=OPEN_PORTS_CACHE_KEY, key=ip)
    if cached_ports is not None:
        logger.info("open ports of %s found in cache: %s", ip, cached_ports)
        return [port for port in cached_ports.decode().split(",") if port != ""]

    client = nmap_wrapper.NmapWrapper(
        options=nmap_options.get_port_discovery_options(options=options)
    )
    open_ports = client.discover_open_ports(host=ip)
    persist.hash_add(hash_name=OPEN_PORTS_CACHE_KEY, mapping={ip: ",".join(open_ports)})
    logger.info("open ports of %s cached: %s", ip, open_ports)
    return open_ports


def resolve_ips(domain_name: str) -> list[str]:
    """Resolve a domain name to its IPv4 and IPv6 addresses, IPv4 first, each sorted numerically.

    NAT64 addresses are left out: they are IPv4 addresses a DNS64 resolver translated.
    """
    ips: set[str] = set()
    for family in (socket.AF_INET, socket.AF_INET6):
        try:
            addresses = socket.getaddrinfo(
                host=domain_name,
                port=None,
                family=family,
                type=socket.SOCK_STREAM,
            )
        except (socket.gaierror, UnicodeError):
            continue
        ips.update(str(address[4][0]) for address in addresses)
    return sorted(
        (ip for ip in ips if _is_nat64_address(ip=ip) is False),
        key=lambda ip: (ipaddress.ip_address(ip).version, ipaddress.ip_address(ip)),
    )


def _is_nat64_address(ip: str) -> bool:
    """Whether an address is an IPv4 address translated into a NAT64 prefix."""
    address = ipaddress.ip_address(ip)
    return any(address in network for network in NAT64_NETWORKS)


def add_hosts_entry(ip: str, domain_name: str) -> None:
    """Append an entry resolving the domain to the IP to /etc/hosts."""
    entry = f"{ip} {domain_name} {HOSTS_FILE_ENTRY_MARKER}\n"
    try:
        with open(HOSTS_FILE_PATH, "r+", encoding="utf-8") as hosts_file:
            content = hosts_file.read()
            if content != "" and content.endswith("\n") is False:
                hosts_file.write("\n")
            hosts_file.write(entry)
    except OSError as e:
        logger.warning("could not write %s: %s", HOSTS_FILE_PATH, e)
        return
    logger.info("pinned in %s: %s", HOSTS_FILE_PATH, entry.strip())


def remove_hosts_entry(ip: str, domain_name: str) -> None:
    """Remove the entry resolving the domain to the IP from /etc/hosts."""
    entry = f"{ip} {domain_name} {HOSTS_FILE_ENTRY_MARKER}\n"
    try:
        with open(HOSTS_FILE_PATH, "r+", encoding="utf-8") as hosts_file:
            lines = [line for line in hosts_file if line != entry]
            hosts_file.seek(0)
            hosts_file.writelines(lines)
            hosts_file.truncate()
    except OSError as e:
        logger.warning("could not write %s: %s", HOSTS_FILE_PATH, e)
