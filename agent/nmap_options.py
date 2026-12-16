"""Options defining an Nmap scan settings."""

import dataclasses
import enum
import logging
import tempfile

import requests

logger = logging.getLogger(__name__)

# Ports of web servers, which send nothing before a request and whose server the web agents already read.
WEB_PORTS = frozenset({"80", "443", "8080", "8443"})
# Service names of the web ports when nmap does not identify their service.
WEB_PORT_SERVICE_NAMES = {"80": "http", "443": "https", "8080": "http", "8443": "https"}
MAX_PORT = 65535
MAX_PORTS_ARGUMENT_LENGTH = 120000


class TimingTemplate(enum.Enum):
    """Timing config template"""

    T0 = "-T0"
    T1 = "-T1"
    T2 = "-T2"
    T3 = "-T3"
    T4 = "-T4"
    T5 = "-T5"


class PortScanningTechnique(enum.Enum):
    """Nmap multiple port scanning techniques."""

    TCP_SYN = "-sS"
    TCP_CONNECT = "-sT"
    UDP = "-sU"
    SCTP_INIT = "-sY"
    TCP_FULL = "-sN"
    TCP_FIN = "-sF"
    XMAS = "-sX"
    TCP_ACK = "-sA"
    TCP_WINDOW = "-sW"
    TCP_MAIMON = "-sM"
    SCTP_COOKIE = "-sZ"


@dataclasses.dataclass
class NmapOptions:
    """Storing the options of a Nmap scan."""

    dns_resolution: bool = True
    dns_servers: list[str] | None = None
    ports: str | None = None
    tcp_syn_ping_ports: str | None = None
    top_ports: None | int = None
    fast_mode: bool = False
    timing_template: TimingTemplate = TimingTemplate.T3
    script_default: bool = False
    scripts: list[str] | None = dataclasses.field(
        default_factory=lambda: ["default", "banner"]
    )
    version_detection: bool = True
    version_intensity: int | None = None
    os_detection: bool = True
    port_scanning_techniques: list[PortScanningTechnique] = dataclasses.field(
        default_factory=lambda: [
            PortScanningTechnique.TCP_SYN,
        ]
    )
    no_ping: bool = True
    privileged: bool | None = None
    host_timeout: int | None = None
    # Ports the banner script runs on, in the syntax of -p; all ports when None.
    banner_ports: str | None = None

    def _set_os_detection_option(self) -> list[str]:
        """Appends the os detection option to the list of nmap options."""
        command_options = []
        if self.os_detection is True:
            command_options.append("-O")
        return command_options

    def _set_version_detection_option(self) -> list[str]:
        """Appends the version detection option to the list of nmap options."""
        command_options = []
        if self.version_detection is True:
            command_options.append("-sV")
            if self.version_intensity is not None:
                command_options.extend(
                    ["--version-intensity", str(self.version_intensity)]
                )
        return command_options

    def _set_host_discovery_options(self) -> list[str]:
        options = []
        if self.no_ping is True:
            options.append("-Pn")
        if self.tcp_syn_ping_ports is not None:
            options.append(f"-PS{self.tcp_syn_ping_ports}")
        return options

    def _set_privileged(self) -> list[str]:
        if self.privileged is True:
            return ["--privileged"]
        elif self.privileged is False:
            return ["--unprivileged"]
        else:
            return []

    def _set_dns_resolution_option(self) -> list[str]:
        """Appends the dns resolution option to the list of nmap options."""
        command_options = []
        if self.dns_resolution is True:
            command_options.append("-R")
            if self.dns_servers:
                dns_servers = ",".join([str(dns) for dns in self.dns_servers])
                command_options.append(f"--dns-servers {dns_servers}")
        else:
            command_options.append("-n")
        return command_options

    def _set_ports_option(self) -> list[str]:
        """Appends the ports option to the list of nmap options."""
        if self.fast_mode is True:
            return ["-F"]
        elif self.top_ports is not None:
            return ["--top-ports", str(self.top_ports)]
        elif self.ports is not None:
            return ["-p", self.ports]
        else:
            return []

    def _set_timing_option(self) -> list[str]:
        """Appends the timing template option to the list of nmap options."""
        return [self.timing_template.value]

    def _set_port_scanning_techniques(self) -> list[str]:
        """Appends the port scanning technique to the list of nmap options."""
        return [tech.value for tech in self.port_scanning_techniques]

    def _set_script_default(self) -> list[str]:
        if self.script_default is True:
            return ["-sC"]
        else:
            return []

    def _set_scripts(self) -> list[str]:
        if self.scripts is not None and len(self.scripts) > 0:
            return self._run_scripts_command(self.scripts) + self._set_banner_ports()
        else:
            return []

    def _set_banner_ports(self) -> list[str]:
        if self.banner_ports is None:
            return []
        return ["--script-args", f"banner.ports={self.banner_ports}"]

    def _run_scripts_command(self, scripts: list[str]) -> list[str]:
        """Run nmap scan on the provided scripts"""

        command = []
        for script in scripts:
            if script.startswith("http"):
                with tempfile.NamedTemporaryFile(delete=False) as t:
                    r = requests.get(script, allow_redirects=True, timeout=60)
                    t.write(r.content)
                    command.extend(["--script", t.name])
            else:
                command += ["--script", script]

        return command

    def _set_host_timeout(self) -> list[str]:
        if self.host_timeout is not None:
            return ["--host-timeout", str(self.host_timeout)]
        else:
            return []

    @property
    def command_options(self) -> list[str]:
        """Computes the list of nmap options."""
        command_options = []
        command_options.extend(self._set_os_detection_option())
        command_options.extend(self._set_version_detection_option())
        command_options.extend(self._set_dns_resolution_option())
        command_options.extend(self._set_ports_option())
        command_options.extend(self._set_timing_option())
        command_options.extend(self._set_port_scanning_techniques())
        command_options.extend(self._set_host_discovery_options())
        command_options.extend(self._set_privileged())
        command_options.extend(self._set_scripts())
        command_options.extend(self._set_script_default())
        command_options.extend(self._set_host_timeout())
        return command_options


def get_ports_except_web_ports() -> str:
    """Every TCP port but the web ports, as port ranges in the syntax of -p."""
    ranges = []
    start = 1
    for port in sorted(int(web_port) for web_port in WEB_PORTS):
        if start < port:
            ranges.append(f"{start}-{port - 1}")
        start = port + 1
    ranges.append(f"{start}-{MAX_PORT}")
    return ",".join(ranges)


def get_port_discovery_options(options: NmapOptions) -> NmapOptions:
    """Ports-only version of the options.

    Keeps the port selection, timing, host discovery and host timeout, but drops service
    detection, scripts and OS detection, so the scan only finds which ports are open.
    """
    return dataclasses.replace(
        options,
        scripts=None,
        script_default=False,
        version_detection=False,
        os_detection=False,
    )


def build_port_ranges(ports: list[str]) -> list[str]:
    """Port list as consecutive port ranges, each in the syntax of -p."""
    numbers = sorted({int(port) for port in ports})
    ranges = []
    index = 0
    while index < len(numbers):
        first = numbers[index]
        last = first
        while index + 1 < len(numbers) and numbers[index + 1] == last + 1:
            index += 1
            last = numbers[index]
        ranges.append(str(first) if first == last else f"{first}-{last}")
        index += 1
    return ranges


def split_port_ranges(port_ranges: list[str]) -> list[str]:
    """Port ranges as -p values, each shorter than MAX_PORTS_ARGUMENT_LENGTH, together covering every range."""
    values: list[str] = []
    current: list[str] = []
    current_length = 0
    for port_range in port_ranges:
        if (
            len(current) > 0
            and current_length + len(port_range) + 1 > MAX_PORTS_ARGUMENT_LENGTH
        ):
            values.append(",".join(current))
            current = []
            current_length = 0
        current.append(port_range)
        current_length += len(port_range) + 1
    if len(current) > 0:
        values.append(",".join(current))
    return values


def get_open_ports_scans_options(
    options: NmapOptions, open_ports: list[str]
) -> list[NmapOptions]:
    """Versions of the options that together scan the given open ports, each with a bounded -p value.

    Only the first scan keeps the OS detection, a host level option that the other scans would repeat.
    """
    ports_values = split_port_ranges(port_ranges=build_port_ranges(ports=open_ports))
    return [
        _get_ports_scan_options(
            options=options
            if index == 0
            else dataclasses.replace(options, os_detection=False),
            ports=ports,
        )
        for index, ports in enumerate(ports_values)
    ]


def get_open_ports_scan_options(
    options: NmapOptions, open_ports: list[str]
) -> NmapOptions:
    """Version of the options that scans only the given open ports.

    Port selection by top ports or fast mode is cleared so that -p applies, and host discovery
    is skipped with -Pn, since the host is known to be up.
    """
    return _get_ports_scan_options(
        options=options, ports=",".join(build_port_ranges(ports=open_ports))
    )


def _get_ports_scan_options(options: NmapOptions, ports: str) -> NmapOptions:
    """The options scanning the -p value, without top ports, fast mode or host discovery."""
    return dataclasses.replace(
        options,
        ports=ports,
        top_ports=None,
        fast_mode=False,
        no_ping=True,
        tcp_syn_ping_ports=None,
    )
