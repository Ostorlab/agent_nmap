from typing import Any

from typing_extensions import TypedDict

from agent import generators


class DomainNameService(TypedDict):
    name: str
    port: int | str | None
    schema: str | None
    state: str | None


class PortService(TypedDict):
    host: str | None
    version: str | None
    port: int
    protocol: str | None
    state: str | None
    service: str | None
    banner: str | None
    address: str | None
    addr_version: str | None


class OSFingerprint(TypedDict):
    host: str | None
    version: str | None
    library_type: str
    library_name: str | None
    library_version: str | None
    detail: str | None


class ServiceLibraryFingerprint(TypedDict):
    host: str | None
    mask: str
    version: str | None
    library_type: str
    library_version: str | None
    service: str | None
    port: int
    protocol: str | None
    library_name: str
    detail: str
    addr_version: str | None
    cpe: str | None


class DomainNameServiceLibraryFingerprint(TypedDict):
    name: str
    port: int
    schema: str | None
    library_name: str
    library_version: str | None
    library_type: str
    detail: str
    cpe: str | None


BLACKLISTED_SERVICES = ["tcpwrapped"]


def _as_list(value: Any) -> list[Any]:
    """The entries of an nmap XML element, which is a dict for one entry and empty for none."""
    if isinstance(value, dict):
        return [value]
    if isinstance(value, list):
        return value
    return []


def get_domain_name_services(
    scan_results: dict[str, Any], domain_name: str
) -> list[DomainNameService]:
    domain_name_services = []
    if scan_results is not None and scan_results.get("nmaprun") is not None:
        for data in generators.get_services(scan_results):
            if data.get("service") in BLACKLISTED_SERVICES:
                continue
            domain_name_service: DomainNameService = {
                "name": domain_name,
                "port": data.get("port"),
                "schema": data.get("service"),
                "state": data.get("state"),
            }
            # The domain's addresses often answer the same: each service is reported once.
            if domain_name_service in domain_name_services:
                continue
            domain_name_services.append(domain_name_service)
    return domain_name_services


def get_port_services(scan_results: dict[str, Any]) -> list[PortService]:
    port_services = []
    if scan_results is not None and scan_results.get("nmaprun") is not None:
        up_hosts = scan_results["nmaprun"].get("host", [])
        if isinstance(up_hosts, dict):
            up_hosts = [up_hosts]

        for host in up_hosts:
            version = host.get("address", {}).get("@addrtype")
            address = host.get("address", {}).get("@addr")
            for data in generators.get_host_services(host):
                if data.get("service") in BLACKLISTED_SERVICES:
                    continue
                service: PortService = {
                    "host": data.get("host"),
                    "version": data.get("version"),
                    "port": int(data.get("port") or 0),
                    "protocol": data.get("protocol"),
                    "state": data.get("state"),
                    "service": data.get("service"),
                    "banner": data.get("banner"),
                    "address": address,
                    "addr_version": version,
                }
                port_services.append(service)
    return port_services


def get_open_ports(scan_results: dict[str, Any]) -> list[str]:
    """Returns the sorted, de-duplicated open port numbers found in an nmap scan result."""
    open_ports: set[str] = set()
    if scan_results is None or scan_results.get("nmaprun") is None:
        return []
    hosts = scan_results["nmaprun"].get("host", [])
    if isinstance(hosts, dict):
        hosts = [hosts]
    for host in hosts:
        ports = (host.get("ports") or {}).get("port", [])
        if isinstance(ports, dict):
            ports = [ports]
        for port in ports:
            if (port.get("state") or {}).get("@state") == "open":
                open_ports.add(port.get("@portid", ""))
    return sorted((p for p in open_ports if p != ""), key=int)


def get_hosts_count(scan_results: dict[str, Any]) -> int | None:
    """Returns the number of hosts nmap counted in a scan result, up or down, None when it is missing."""
    nmaprun = scan_results.get("nmaprun") or {}
    hosts = (nmaprun.get("runstats") or {}).get("hosts") or {}
    total = hosts.get("@total")
    return int(total) if total is not None else None


def get_port_reasons(scan_results: dict[str, Any]) -> set[str]:
    """Returns the reasons nmap gives for the states of all the ports of a scan result."""
    reasons: set[str] = set()
    for host in _as_list((scan_results.get("nmaprun") or {}).get("host")):
        ports = host.get("ports") or {}
        for port in _as_list(ports.get("port")):
            reasons.add((port.get("state") or {}).get("@reason", ""))
        for extra_ports in _as_list(ports.get("extraports")):
            for extra_reason in _as_list(extra_ports.get("extrareasons")):
                reasons.add(extra_reason.get("@reason", ""))
    return reasons


def get_os_fingerprints(scan_results: dict[str, Any]) -> list[OSFingerprint]:
    os_fingerprints = []
    if (
        scan_results is not None
        and scan_results.get("nmaprun") is not None
        and scan_results["nmaprun"].get("host") is not None
    ):
        up_hosts = scan_results["nmaprun"].get("host", [])
        if isinstance(up_hosts, dict):
            up_hosts = [up_hosts]

        for host in up_hosts:
            if (
                host.get("os", {}) is not None
                and host.get("os", {}).get("osmatch") is not None
            ):
                os_match = host.get("os").get("osmatch")
                if isinstance(os_match, list):
                    if len(os_match) > 0:
                        os_match_highest = os_match[0]
                        if isinstance(os_match_highest, dict):
                            pass
                        elif (
                            isinstance(os_match_highest, list)
                            and len(os_match_highest) > 0
                        ):
                            os_match_highest = os_match_highest[0]
                        else:
                            continue
                    else:
                        continue
                elif isinstance(os_match, dict):
                    os_match_highest = os_match
                else:
                    continue

                os_class = os_match_highest.get("osclass", {})

                if isinstance(os_class, list) and len(os_class) > 0:
                    os_class = os_class[0]
                elif os_class == []:
                    continue

                fingerprint: OSFingerprint = {
                    "host": host.get("address", {}).get("@addr"),
                    "version": host.get("address", {}).get("@addrtype"),
                    "library_type": "OS",
                    "library_name": os_class.get("@osfamily"),
                    "library_version": os_class.get("@osgen"),
                    "detail": os_match_highest.get("@name"),
                }
                os_fingerprints.append(fingerprint)
    return os_fingerprints


def get_service_libraries(
    scan_results: dict[str, Any],
    report_banners_as_libraries: bool = True,
) -> list[ServiceLibraryFingerprint]:
    libraries = []
    if (
        scan_results is not None
        and scan_results.get("nmaprun") is not None
        and scan_results["nmaprun"].get("host") is not None
    ):
        up_hosts = scan_results["nmaprun"].get("host", [])
        if isinstance(up_hosts, dict):
            up_hosts = [up_hosts]

        for host in up_hosts:
            version = host.get("address", {}).get("@addrtype")
            default_mask: str
            if version == "ipv4":
                default_mask = "32"
            elif version == "ipv6":
                default_mask = "128"
            else:
                raise ValueError(f"Incorrect ip version {version}")

            for data in generators.get_host_services(host):
                if data.get("service") in BLACKLISTED_SERVICES:
                    continue
                data_product = data.get("product")
                data_banner = data.get("banner")
                if data_product is not None and data_product != "":
                    fingerprint: ServiceLibraryFingerprint = {
                        "host": data.get("host"),
                        "mask": data.get("mask") or default_mask,
                        "version": data.get("version"),
                        "library_type": "BACKEND_COMPONENT",
                        "service": data.get("service"),
                        "port": int(data.get("port") or 0),
                        "protocol": data.get("protocol"),
                        "library_name": data_product,
                        "library_version": data.get("product_version"),
                        "detail": data_product,
                        "addr_version": version,
                        "cpe": data.get("cpe"),
                    }
                    libraries.append(fingerprint)
                if (
                    report_banners_as_libraries is True
                    and data_banner is not None
                    and data_banner != ""
                ):
                    fingerprint = {
                        "host": data.get("host"),
                        "mask": data.get("mask") or default_mask,
                        "version": data.get("version"),
                        "library_type": "BACKEND_COMPONENT",
                        "service": data.get("service"),
                        "port": int(data.get("port") or 0),
                        "protocol": data.get("protocol"),
                        "library_name": data_banner,
                        "detail": data_banner,
                        "addr_version": version,
                        "library_version": None,
                        "cpe": None,
                    }
                    libraries.append(fingerprint)
    return libraries


def get_domain_name_service_library_fingerprints(
    scan_results: dict[str, Any],
    domain_name: str,
    report_banners_as_libraries: bool = True,
) -> list[DomainNameServiceLibraryFingerprint]:
    fingerprints = []
    if (
        scan_results is not None
        and scan_results.get("nmaprun") is not None
        and scan_results["nmaprun"].get("host") is not None
    ):
        up_hosts = scan_results["nmaprun"].get("host", [])
        if isinstance(up_hosts, dict):
            up_hosts = [up_hosts]

        for data in generators.get_services(scan_results):
            if data.get("service") in BLACKLISTED_SERVICES:
                continue
            data_product = data.get("product")
            data_banner = data.get("banner")
            if data_product is not None and data_product != "":
                fp: DomainNameServiceLibraryFingerprint = {
                    "name": domain_name,
                    "port": int(data.get("port") or 0),
                    "schema": data.get("service"),
                    "library_name": data_product,
                    "library_version": data.get("product_version"),
                    "library_type": "BACKEND_COMPONENT",
                    "detail": f"Nmap Detected {data_product} on {domain_name}",
                    "cpe": data.get("cpe"),
                }
                if fp not in fingerprints:
                    fingerprints.append(fp)
            if (
                report_banners_as_libraries is True
                and data_banner is not None
                and data_banner != ""
            ):
                fp = {
                    "name": domain_name,
                    "port": int(data.get("port") or 0),
                    "schema": data.get("service"),
                    "library_name": data_banner,
                    "library_version": None,
                    "library_type": "BACKEND_COMPONENT",
                    "detail": f"Nmap Detected {data_banner} on {domain_name}",
                    "cpe": None,
                }
                if fp not in fingerprints:
                    fingerprints.append(fp)
    return fingerprints
