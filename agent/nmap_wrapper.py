"""Wrapper for Nmap Network Scanner."""

import ipaddress
import logging
import subprocess
from typing import Any
from xml.parsers import expat

import xmltodict

from agent import nmap_options
from agent import result_parser

XML_OUTPUT_PATH = "/tmp/xmloutput"
NORMAL_OUTPUT_PATH = "/tmp/normal"
NO_ROUTE_REASONS = {"net-unreach"}

logger = logging.getLogger(__name__)


class Error(Exception):
    """Base error of the nmap wrapper."""


class OutputParsingError(Error):
    """Error when the XML output of an nmap scan cannot be parsed."""


class NoRouteError(Error):
    """Error when nmap has no route to its target, so its open ports are unknown."""


def parse_output(xml_output: str) -> dict[str, Any]:
    """Parse the xml_output of the nmap scan command.

    Args:
        xml_output: output of the nmap scan command.

    Returns:
        dict of the scan's result.
    """
    try:
        parsed_xml: dict[str, Any] = xmltodict.parse(xml_output, disable_entities=True)
        return parsed_xml
    except expat.ExpatError as parsing_error:
        logger.error(
            "Error parsing XML output: %s - XML output: %s", parsing_error, xml_output
        )
        return {}


def _raise_if_no_route(scan_results: dict[str, Any], target: str) -> None:
    """Raise when nmap had no route to the target, which it does not report as a failure.

    A SYN scan skips the target and counts no host. A connect scan reports the host with every port unreachable.
    """
    if (
        result_parser.get_hosts_count(scan_results=scan_results) == 0
        or result_parser.get_port_reasons(scan_results=scan_results) == NO_ROUTE_REASONS
    ):
        raise NoRouteError(f"nmap has no route to {target}")


class NmapWrapper:
    """Wrapper class for the Nmap Security Scanner."""

    def __init__(self, options: nmap_options.NmapOptions) -> None:
        """Constructs all the necessary attributes for the object.

        Args:
            options: options of the nmap scan.
        """
        self._options = options

    def construct_command_host(self, host: str, mask: int) -> list[str]:
        """
        Construct the Nmap command to be run.

        Args:
            host: which host to be scanned.
            mask: mask to be used in the scan.

        Returns:
            list of the arguments that will be used to run the scan process.
        """
        ip_version = ipaddress.ip_address(address=host).version
        command = [
            "nmap",
            *self._options.command_options,
            "-oX",
            XML_OUTPUT_PATH,
            "-oN",
            NORMAL_OUTPUT_PATH,
        ]
        if ip_version == 6:
            command.append("-6")
        command.append(f"{host}/{mask}")
        return command

    def _construct_command_domain(
        self, domain_name: str, is_ipv6: bool = False
    ) -> list[str]:
        """
        Construct the Nmap command to be run.

        Args:
            domain: which domain to be scanned.
            is_ipv6: scan the domain's IPv6 address instead of its IPv4 address.

        Returns:
            list of the arguments that will be used to run the scan process.
        """
        command = [
            "nmap",
            *self._options.command_options,
            "-oX",
            XML_OUTPUT_PATH,
            "-oN",
            NORMAL_OUTPUT_PATH,
        ]
        if is_ipv6 is True:
            command.append("-6")
        command.append(domain_name)
        return command

    def scan_hosts(self, hosts: str, mask: int) -> tuple[dict[str, Any], str]:
        """Run the scan with nmap.

        Args:
            hosts: which hosts to be scanned.
            mask: mask to be used in the scan.

        Returns:
            result of the scan.

        Raises:
            NoRouteError: nmap has no route to the hosts.
        """
        logger.info("running the nmap scan")
        command = self.construct_command_host(hosts, mask)

        subprocess.run(command, check=True)

        with open(XML_OUTPUT_PATH, "r", encoding="utf-8", errors="replace") as o:
            scan_results = parse_output(o.read())
        _raise_if_no_route(scan_results=scan_results, target=f"{hosts}/{mask}")

        with open(NORMAL_OUTPUT_PATH, "r", encoding="utf-8", errors="replace") as o:
            normal_results = o.read()

        return scan_results, normal_results

    def discover_open_ports(self, host: str) -> list[str]:
        """Run a port-only scan of a single IP and return its open ports.

        Args:
            host: IP address to scan.

        Returns:
            Sorted list of open port numbers, empty if none were found or the scan timed out.

        Raises:
            OutputParsingError: the XML output could not be parsed, so the open ports are unknown.
            NoRouteError: nmap has no route to the host, so the open ports are unknown.
        """
        mask = 32 if ipaddress.ip_address(address=host).version == 4 else 128
        logger.info("discovering open ports of %s", host)
        command = self.construct_command_host(host=host, mask=mask)
        subprocess.run(command, check=True)

        with open(XML_OUTPUT_PATH, "r", encoding="utf-8", errors="replace") as o:
            scan_results = parse_output(o.read())

        if scan_results == {}:
            raise OutputParsingError(f"could not parse the nmap output of {host}")
        _raise_if_no_route(scan_results=scan_results, target=host)

        return result_parser.get_open_ports(scan_results=scan_results)

    def scan_domain(
        self, domain_name: str, is_ipv6: bool = False
    ) -> tuple[dict[str, Any], str]:
        """Run the scan with nmap.

        Args:
            domain_name: which domain name to be scanned.
            is_ipv6: scan the domain's IPv6 address instead of its IPv4 address.

        Returns:
            result of the scan.
        """
        logger.info("running the nmap scan")
        command = self._construct_command_domain(
            domain_name=domain_name, is_ipv6=is_ipv6
        )
        subprocess.run(command, check=True)

        with open(XML_OUTPUT_PATH, "r", encoding="utf-8", errors="replace") as o:
            scan_results = parse_output(o.read())

        with open(NORMAL_OUTPUT_PATH, "r", encoding="utf-8", errors="replace") as o:
            normal_results = o.read()

        return scan_results, normal_results
