"""Generators of the messages' data that will be sent after the scan is complete."""

import logging
from collections.abc import Iterator
from typing import Any

IP_VERSIONS = {"ipv4": 4, "ipv6": 6}
# nmap names the protocol it found inside a TLS tunnel; these are the names of their TLS forms.
TLS_SERVICE_NAMES = {"http": "https"}
TLS_TUNNEL = "ssl"

logger = logging.getLogger(__name__)


def get_services(
    scan_result: dict[str, dict[str, list[dict[str, Any]] | dict[str, dict[str, Any]]]],
) -> Iterator[dict[str, Any]]:
    """Generator of data for messages of type v3.asset.ip.v[4,6].port.service

    Args:
       scan_result: dictionary of the result of the nmap scan.

    Yields:
        dictionary of the services."""

    try:
        up_hosts = scan_result["nmaprun"].get("host", [])
        # nmap returns a list of hosts, however in the case of only one, it returns it as a dict. thus the lines below.
        if isinstance(up_hosts, dict):
            up_hosts = [up_hosts]

        for host in up_hosts:
            yield from get_host_services(host)
    except KeyError as e:
        logger.error(e)


def get_host_services(host: dict[str, Any]) -> Iterator[dict[str, Any]]:
    """Generator of the services of a single host entry of the nmap scan result.

    Args:
       host: dictionary of one host of the nmap scan result.

    Yields:
        dictionary of the services of that host only."""

    address = host.get("address", {}).get("@addr")
    ip_version = host.get("address", {}).get("@addrtype")
    version = IP_VERSIONS.get(ip_version, 4)

    ports = host.get("ports", {}).get("port", [])
    # nmap returns a list of ports, however in the case of only one, it returns it as a dict.
    # thus the lines below.
    if isinstance(ports, dict):
        ports = [ports]
    for port in ports:
        if (port.get("state") or {}).get("@state") != "open":
            continue
        # A fresh dict per port so yielded items do not alias each other.
        data: dict[str, Any] = {"host": address, "version": version}
        data["port"] = int(port.get("@portid"))
        data["protocol"] = port.get("@protocol")
        data["state"] = port.get("state", {}).get("@state", "closed")
        data["service"] = _service_name(
            port.get("service", {}).get("@name", ""),
            port.get("service", {}).get("@tunnel"),
        )
        data["product"] = port.get("service", {}).get("@product", "")
        data["product_version"] = port.get("service", {}).get("@version", "")
        data["banner"] = get_script_by_name(name="banner", port=port)
        details = _script_details(port)
        if len(details) > 0:
            data["details"] = details
        yield data


def _script_details(port: dict[str, Any]) -> list[dict[str, str]]:
    """The id and output of each script that ran on the port, in document order."""
    scripts = port.get("script", [])
    # xmltodict returns a dict for a single script and a list for several.
    if isinstance(scripts, dict):
        scripts = [scripts]
    details = []
    for script in scripts:
        script_id = script.get("@id")
        if script_id is None:
            continue
        detail = {"script": script_id}
        if script.get("@output") is not None:
            detail["output"] = script["@output"]
        details.append(detail)
    return details


def _service_name(name: str, tunnel: str | None) -> str:
    """The service name, with the TLS form of a protocol nmap found inside a TLS tunnel."""
    if tunnel == TLS_TUNNEL:
        return TLS_SERVICE_NAMES.get(name, name)
    return name


# get banner from script
def get_script_by_name(
    name: str, port: dict[str, dict[str, str] | list[dict[str, str]]]
) -> str | None:
    """Get the banner from the port.

    Args:
        name: name of the script.
        port: port dictionary.

    Returns: banner string."""

    try:
        # check if script is present and then have multiple scripts
        if "script" in port:
            if isinstance(port["script"], list):
                for script in port["script"]:
                    if script.get("@id") == name:
                        if script.get("@output") is None:
                            return None
                        else:
                            return str(script["@output"])
            else:
                if port["script"].get("@id") == name:
                    if port["script"].get("@output") is None:
                        return None
                    else:
                        return str(port["script"]["@output"])
    except KeyError as e:
        logger.error(e)
    return None
