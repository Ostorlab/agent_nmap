"""Options defining an Nmap scan settings."""

import dataclasses
import enum
import logging
import tempfile

import requests

logger = logging.getLogger(__name__)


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
            return self._run_scripts_command(self.scripts)
        else:
            return []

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


def get_open_ports_scan_options(
    options: NmapOptions, open_ports: list[str]
) -> NmapOptions:
    """Version of the options that scans only the given open ports.

    Port selection by top ports or fast mode is cleared so that -p applies, and host discovery
    is skipped with -Pn, since the host is known to be up.
    """
    return dataclasses.replace(
        options,
        ports=",".join(open_ports),
        top_ports=None,
        fast_mode=False,
        no_ping=True,
        tcp_syn_ping_ports=None,
    )
