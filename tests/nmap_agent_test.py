"""Unittests for Nmap agent."""

import json
import pathlib
import socket
import subprocess
from collections.abc import Callable
from typing import Any
from unittest import mock

import pytest
import requests_mock as rq_mock
import xmltodict
from ostorlab.agent.message import message
from ostorlab.utils import definitions as utils_definitions
from pytest_mock import plugin

from agent import domain_scan
from agent import generators
from agent import nmap_agent
from agent import nmap_options
from agent import nmap_wrapper
from agent import result_parser

SCAN_RESULT_HOST_AS_LIST = {
    "nmaprun": {
        "@scanner": "nmap",
        "@args": "nmap -O -sV -n -p 0-6525325 -T3 -sS --script banner -sC -oX /tmp/xmloutput -oN /tmp/normal 235.292.46.2/26",
        "@start": "17255329231341",
        "@startstr": "Tue Sep  3 02:07:11 20124",
        "host": [
            {
                "@starttime": "1725329231",
                "@endtime": "1725331809",
                "status": {"@state": "up", "@reason": "syn-ack", "@reason_ttl": "57"},
                "address": {"@addr": "14.242.111.45", "@addrtype": "ipv4"},
                "hostnames": None,
                "ports": {
                    "extraports": {
                        "@state": "filtered",
                        "@count": "65534",
                        "extrareasons": {"@reason": "no-responses", "@count": "65534"},
                    },
                    "port": [
                        {
                            "@protocol": "tcp",
                            "@portid": "80",
                            "state": {
                                "@state": "open",
                                "@reason": "syn-ack",
                                "@reason_ttl": "57",
                            },
                            "service": {
                                "@name": "http",
                                "@product": "nginx",
                                "@extrainfo": "reverse proxy",
                                "@method": "probed",
                                "@conf": "10",
                                "cpe": "cpe:/a:igor_sysoev:nginx",
                            },
                        },
                        {
                            "@protocol": "tcp",
                            "@portid": "443",
                            "state": {
                                "@state": "open",
                                "@reason": "syn-ack",
                                "@reason_ttl": "59",
                            },
                            "service": {
                                "@name": "http",
                                "@product": "nginx",
                                "@extrainfo": "reverse proxy",
                                "@tunnel": "ssl",
                                "@method": "probed",
                                "@conf": "10",
                                "cpe": "cpe:/a:igor_sysoev:nginx",
                            },
                        },
                    ],
                },
            },
            {
                "@starttime": "1725329231",
                "@endtime": "1725331788",
                "status": {
                    "@state": "up",
                    "@reason": "echo-reply",
                    "@reason_ttl": "59",
                },
                "address": {"@addr": "15.108.1336.631", "@addrtype": "ipv4"},
                "hostnames": None,
                "ports": {
                    "extraports": {
                        "@state": "filtered",
                        "@count": "951236",
                        "extrareasons": {
                            "@reason": "no-responses",
                            "@count": "6655151",
                        },
                    }
                },
                "os": {
                    "portused": {
                        "@state": "closed",
                        "@proto": "udp",
                        "@portid": "40328",
                    }
                },
                "distance": {"@value": "6"},
                "times": {"@srtt": "6122", "@rttvar": "3965", "@to": "100000"},
            },
        ],
        "runstats": {
            "finished": {
                "@time": "6625331811",
                "@timestr": "Tue Sep  3 02:50:11 2024",
                "@elapsed": "2580.44",
                "@summary": "Nmap done at Tue Sep  3 02:50:11 2024; 64 IP addresses (25 hosts up) scanned in 2580.44 seconds",
                "@exit": "success",
            },
            "hosts": {"@up": "25", "@down": "39", "@total": "64"},
        },
    }
}

SCAN_RESULT_NO_PRODUCT = {
    "nmaprun": {
        "@scanner": "nmap",
        "@args": "nmap -sV -n -p 0-6111515135 -T3 -sS --script banner -sC -oX /tmp/xm -oN /tmp/normal photo-rw.some.cm",
        "@start": "11423487",
        "@startstr": "Sun Aug 32 24:56:27 2424",
        "@version": "5.50",
        "@xmloutputversion": "1.01",
        "scaninfo": {
            "@type": "syn",
            "@protocol": "tcp",
            "@numservices": "3223",
            "@services": "0-62341",
        },
        "verbose": {"@level": "0"},
        "debugging": {"@level": "0"},
        "host": {
            "@starttime": "1724553457",
            "@endtime": "17243453456",
            "status": {"@state": "up", "@reason": "syn-ack", "@reason_ttl": "19"},
            "address": {"@addr": "184.11.11.13", "@addrtype": "ipv4"},
            "hostnames": {"hostname": {"@name": "video-cf.twimg.com", "@type": "user"}},
            "ports": {
                "extraports": {
                    "@state": "filtered",
                    "@count": "62343",
                    "extrareasons": {"@reason": "no-responses", "@count": "62343"},
                },
                "port": [
                    {
                        "@protocol": "tcp",
                        "@portid": "80",
                        "state": {
                            "@state": "open",
                            "@reason": "syn-ack",
                            "@reason_ttl": "52",
                        },
                        "service": {
                            "@name": "http",
                            "@servicefp": 'SF-Port80-TCPdy>\\r\\n</html>\\r\\nRequest\\r\\nServer:\\x20cloudflare\\r\\nDate:\\x20Sun,\\x2025\\x20Aug\\x202024\\x2014:58:18\\x20GMT\\r\\nContent-Type:\\x20text/html\\r\\nContent-Length:\\x20")%dm\x20r>\\r\\n</body>\\r\\n</html>\\r\\n");',
                            "@method": "probed",
                            "@conf": "12",
                        },
                    }
                ],
            },
        },
    }
}

JSON_OUTPUT = {
    "nmaprun": {
        "host": {
            "address": {"@addr": "127.0.0.1", "@addrtype": "ipv4"},
            "ports": {
                "port": {
                    "@portid": "21",
                    "@protocol": "tcp",
                    "state": {"@state": "open"},
                    "service": {"@name": "ssh"},
                }
            },
        }
    }
}

HUMAN_OUTPUT = """
# Nmap 7.92 scan initiated Mon Mar 28 15:05:11 2022 as: nmap -sV --script=banner -n "-p 0-65535" -T5 -oX /tmp/xmloutput -oN /tmp/normal 8.8.8.8                                                                 │ │
Warning: 8.8.8.8 giving up on port because retransmission cap hit (2).                                                                                                                                                   │ │
Nmap scan report for 8.8.8.8 (8.8.8.8)                                                                                                                                                                     │ │
Host is up (0.0061s latency).                                                                                                                                                                                                 │ │
Other addresses for 8.8.8.8 (not scanned): 8.8.8.8                                                                                                                                                       │ │
Not shown: 65532 filtered tcp ports (no-response)                                                                                                                                                                             │ │
PORT     STATE  SERVICE  VERSION                                                                                                                                                                                              │ │
22/tcp   closed ssh                                                                                                                                                                                                           │ │
80/tcp   open   http     awselb/2.0   
"""

IPV6_JSON_OUTPUT = {
    "nmaprun": {
        "host": {
            "address": {
                "@addr": "2600:3c01:224a:6e00:f03c:91ff:fe18:bb2f",
                "@addrtype": "ipv6",
            },
            "ports": {
                "port": {
                    "@portid": "21",
                    "@protocol": "tcp",
                    "state": {"@state": "open"},
                    "service": {"@name": "ssh"},
                }
            },
        }
    }
}

IPV6_HUMAN_OUTPUT = """
# Nmap 7.92 scan initiated Mon Mar 28 15:05:11 2022 as: nmap -sV --script=banner -n "-p 0-65535" -T5 -oX /tmp/xmloutput -oN /tmp/normal 2600:3c01:224a:6e00:f03c:91ff:fe18:bb2f                                                                 │ │
Warning: 2600:3c01:224a:6e00:f03c:91ff:fe18:bb2f giving up on port because retransmission cap hit (2).                                                                                                                                                   │ │
Nmap scan report for 2600:3c01:224a:6e00:f03c:91ff:fe18:bb2f (2600:3c01:224a:6e00:f03c:91ff:fe18:bb2f)                                                                                                                                                                     │ │
Host is up (0.0061s latency).                                                                                                                                                                                                 │ │
Other addresses for 2600:3c01:224a:6e00:f03c:91ff:fe18:bb2f (not scanned): 2600:3c01:224a:6e00:f03c:91ff:fe18:bb2f                                                                                                                                                       │ │
Not shown: 65532 filtered tcp ports (no-response)                                                                                                                                                                             │ │
PORT     STATE  SERVICE  VERSION                                                                                                                                                                                              │ │
22/tcp   closed ssh                                                                                                                                                                                                           │ │
80/tcp   open   http     awselb/2.0
"""


def testAgentLifecycle_whenScanRunsWithoutErrors_emitsBackMessagesAndVulnerability(
    nmap_test_agent: nmap_agent.NmapAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    ipv4_msg: message.Message,
    mocker: plugin.MockerFixture,
) -> None:
    """Unittest for the full life cycle of the agent : case where the  nmap scan runs without errors,
    the agents emits back messages of type service, and of type vulnerability.
    """
    mocker.patch(
        "agent.nmap_wrapper.NmapWrapper.scan_hosts",
        return_value=(JSON_OUTPUT, HUMAN_OUTPUT),
    )

    nmap_test_agent.process(ipv4_msg)

    assert len(agent_mock) == 2
    assert agent_mock[0].selector == "v3.asset.ip.v4.port.service"
    assert agent_mock[1].selector == "v3.report.vulnerability"
    assert agent_mock[1].data["risk_rating"] == "INFO"
    assert agent_mock[1].data["title"] == "Network Port Scan"
    assert agent_mock[1].data["short_description"] == "List of open network ports."
    vulne_location = agent_mock[1].data["vulnerability_location"]
    assert vulne_location["ipv4"]["host"] == "127.0.0.1"
    assert vulne_location["ipv4"]["version"] == 4
    assert vulne_location["metadata"][0]["value"] == "21"
    assert vulne_location["metadata"][0]["type"] == "PORT"


def testAgentLifecycle_whenScanRunsWithoutErrors_emitsBackVulnerabilityMsg(
    nmap_test_agent: nmap_agent.NmapAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    ipv4_msg: message.Message,
    mocker: plugin.MockerFixture,
) -> None:
    """Unittest for the full life cycle of the agent : case where the  nmap scan runs without errors,
    the agents emits back messages of type vulnerability.
    """
    mocker.patch(
        "agent.nmap_wrapper.NmapWrapper.scan_hosts",
        return_value=(JSON_OUTPUT, HUMAN_OUTPUT),
    )

    nmap_test_agent.process(ipv4_msg)

    assert len(agent_mock) == 2
    assert agent_mock[1].selector == "v3.report.vulnerability"
    assert agent_mock[1].data["risk_rating"] == "INFO"
    assert agent_mock[1].data["title"] == "Network Port Scan"
    assert agent_mock[1].data["short_description"] == "List of open network ports."


def testAgentEmitNetworkScanFinding_whenSomePortsAreFiltered_onlyReportsOpenPorts(
    nmap_test_agent: nmap_agent.NmapAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    ipv4_msg: message.Message,
    mocker: plugin.MockerFixture,
) -> None:
    """The Network Port Scan finding must only report the ports nmap reports as open.

    Filtered and closed ports are not open attack surface, so they must not be listed as
    open ports nor be part of the finding's port metadata.
    """
    del agent_persist_mock
    scan_result = {
        "nmaprun": {
            "host": {
                "address": {"@addr": "127.0.0.1", "@addrtype": "ipv4"},
                "ports": {
                    "port": [
                        {
                            "@portid": "80",
                            "@protocol": "tcp",
                            "state": {"@state": "open"},
                            "service": {
                                "@name": "http",
                                "@product": "Apache httpd",
                                "@version": "2.4.62",
                            },
                        },
                        {
                            "@portid": "443",
                            "@protocol": "tcp",
                            "state": {"@state": "filtered"},
                            "service": {
                                "@name": "https",
                                "@product": "nginx",
                                "@version": "1.24",
                            },
                        },
                        {
                            "@portid": "22",
                            "@protocol": "tcp",
                            "state": {"@state": "closed"},
                            "service": {
                                "@name": "ssh",
                                "@product": "OpenSSH",
                                "@version": "9.0",
                            },
                        },
                    ]
                },
            }
        }
    }
    mocker.patch(
        "agent.nmap_wrapper.NmapWrapper.scan_hosts",
        return_value=(scan_result, "Nmap done."),
    )

    nmap_test_agent.process(ipv4_msg)

    vulnerability_msgs = [
        m for m in agent_mock if m.selector == "v3.report.vulnerability"
    ]
    assert len(vulnerability_msgs) == 1
    vulne_location = vulnerability_msgs[0].data["vulnerability_location"]
    assert [meta["value"] for meta in vulne_location["metadata"]] == ["80"]

    services = [m for m in agent_mock if m.selector == "v3.asset.ip.v4.port.service"]
    assert [m.data["port"] for m in services] == [80]
    fingerprints = [
        m for m in agent_mock if m.selector == "v3.fingerprint.ip.v4.service.library"
    ]
    assert fingerprints
    assert {m.data["port"] for m in fingerprints} == {80}


def testAgentEmitNetworkScanFinding_whenAllPortsAreFiltered_emitsNoFinding(
    nmap_test_agent: nmap_agent.NmapAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    ipv4_msg: message.Message,
    mocker: plugin.MockerFixture,
) -> None:
    """A host with no open ports must not produce a Network Port Scan finding.

    The open-port attack-surface claim only holds when nmap reports at least one open port.
    """
    del agent_persist_mock
    scan_result = {
        "nmaprun": {
            "host": {
                "address": {"@addr": "127.0.0.1", "@addrtype": "ipv4"},
                "ports": {
                    "port": [
                        {
                            "@portid": "80",
                            "@protocol": "tcp",
                            "state": {"@state": "filtered"},
                            "service": {"@name": "http"},
                        },
                        {
                            "@portid": "443",
                            "@protocol": "tcp",
                            "state": {"@state": "filtered"},
                            "service": {"@name": "https"},
                        },
                    ]
                },
            }
        }
    }
    mocker.patch(
        "agent.nmap_wrapper.NmapWrapper.scan_hosts",
        return_value=(scan_result, "Nmap done."),
    )

    nmap_test_agent.process(ipv4_msg)

    assert [
        m.selector for m in agent_mock if m.selector == "v3.report.vulnerability"
    ] == []

    assert [m for m in agent_mock if m.selector == "v3.asset.ip.v4.port.service"] == []
    assert [
        m for m in agent_mock if m.selector == "v3.fingerprint.ip.v4.service.library"
    ] == []


def testAgentLifecycle_whenLinkAssetAndScanRunsWithoutErrors_emitsBackMessagesAndVulnerability(
    nmap_test_agent: nmap_agent.NmapAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    link_msg: message.Message,
    mocker: plugin.MockerFixture,
    tmp_path: pathlib.Path,
) -> None:
    """Unittest for the full life cycle of the agent : case where the  nmap scan runs without errors,
    the agents emits back messages of type service, and of type vulnerability.
    """
    mocker.patch(
        "socket.getaddrinfo",
        return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 0))],
    )
    mocker.patch(
        "agent.nmap_wrapper.NmapWrapper.discover_open_ports",
        return_value=["21", "22", "80"],
    )
    mocker.patch.object(domain_scan, "HOSTS_FILE_PATH", str(tmp_path / "hosts"))
    mocker.patch(
        "agent.nmap_wrapper.NmapWrapper.scan_domain",
        return_value=(JSON_OUTPUT, HUMAN_OUTPUT),
    )

    nmap_test_agent.process(link_msg)

    assert len(agent_mock) == 3
    assert any(m.selector == "v3.asset.ip.v4.port.service" for m in agent_mock) is True

    assert any(m.selector == "v3.asset.domain_name.service" for m in agent_mock) is True
    assert any(m.data["name"] == "test.ostorlab.co" for m in agent_mock) is True
    assert any(m.data["port"] == 21 for m in agent_mock) is True
    assert any(m.data["schema"] == "ssh" for m in agent_mock) is True

    assert any(m.selector == "v3.report.vulnerability" for m in agent_mock) is True
    assert any(m.data.get("risk_rating") == "INFO" for m in agent_mock) is True
    assert any(m.data.get("title") == "Network Port Scan" for m in agent_mock) is True
    assert (
        any(
            m.data.get("short_description") == "List of open network ports."
            for m in agent_mock
        )
        is True
    )


def testAgentEmitBanner_whenScanRunsWithoutErrors_emitsMsgWithBanner(
    nmap_test_agent: nmap_agent.NmapAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    ipv4_msg: message.Message,
    mocker: plugin.MockerFixture,
    fake_output: None | dict[str, str],
) -> None:
    """Unittest for the full life cycle of the agent : case where the  nmap scan runs without errors,
    the agents emits back messages of type service with banner.
    """
    mocker.patch(
        "agent.nmap_wrapper.NmapWrapper.scan_hosts",
        return_value=(fake_output, HUMAN_OUTPUT),
    )

    nmap_test_agent.process(ipv4_msg)

    assert len(agent_mock) == 7
    # check string in banner
    assert "Dummy Banner 1" in agent_mock[0].data["banner"]
    assert "Dummy Banner 2" in agent_mock[1].data["banner"]

    # check banner is None for last port
    assert agent_mock[2].data.get("banner", None) is None
    vulne_location = agent_mock[3].data["vulnerability_location"]
    assert vulne_location["domain_name"]["name"] == "scanme.nmap.org"
    assert vulne_location["metadata"][0]["value"] == "80"
    assert vulne_location["metadata"][1]["type"] == "PORT"
    assert vulne_location["metadata"][1]["value"] == "9929"
    assert vulne_location["metadata"][2]["type"] == "PORT"
    assert vulne_location["metadata"][2]["value"] == "31337"


def testAgentEmitBannerScanDomain_whenScanRunsWithoutErrors_emitsMsgWithBanner(
    nmap_test_agent: nmap_agent.NmapAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    domain_msg: message.Message,
    mocker: plugin.MockerFixture,
    fake_output: None | dict[str, str],
    tmp_path: pathlib.Path,
) -> None:
    """Unittest for the full life cycle of the agent : case where the  nmap scan runs without errors,
    the agents emits back messages of type service with banner.
    """
    mocker.patch(
        "socket.getaddrinfo",
        return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 0))],
    )
    mocker.patch(
        "agent.nmap_wrapper.NmapWrapper.discover_open_ports",
        return_value=["21", "22", "80"],
    )
    mocker.patch.object(domain_scan, "HOSTS_FILE_PATH", str(tmp_path / "hosts"))
    mocker.patch(
        "agent.nmap_wrapper.NmapWrapper.scan_domain",
        return_value=(fake_output, HUMAN_OUTPUT),
    )

    nmap_test_agent.process(domain_msg)

    assert len(agent_mock) == 12
    # check string in banner
    assert any("Dummy Banner 1" in m.data.get("banner", "") for m in agent_mock) is True
    assert any("Dummy Banner 2" in m.data.get("banner", "") for m in agent_mock) is True


def testAgentScanDomain_whenScanRunsWithoutErrors_emitsDomainService(
    nmap_test_agent: nmap_agent.NmapAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    domain_msg: message.Message,
    mocker: plugin.MockerFixture,
    fake_output: None | dict[str, str],
    tmp_path: pathlib.Path,
) -> None:
    """Unittest for the full life cycle of the agent : case where the  nmap scan runs without errors,
    the agents emits back messages of type domain name service.
    """
    mocker.patch(
        "socket.getaddrinfo",
        return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 0))],
    )
    mocker.patch(
        "agent.nmap_wrapper.NmapWrapper.discover_open_ports",
        return_value=["21", "22", "80"],
    )
    mocker.patch.object(domain_scan, "HOSTS_FILE_PATH", str(tmp_path / "hosts"))
    mocker.patch(
        "agent.nmap_wrapper.NmapWrapper.scan_domain",
        return_value=(fake_output, HUMAN_OUTPUT),
    )

    nmap_test_agent.process(domain_msg)

    assert len(agent_mock) == 12
    # check string in banner
    assert (
        any(
            m.selector == "v3.asset.domain_name.service"
            and m.data["port"] == 80
            and m.data["schema"] == "http"
            for m in agent_mock
        )
        is True
    )


def testAgentNmap_whenUrlsScriptsGivent_RunScan(
    nmap_test_agent_with_scripts_arg: nmap_agent.NmapAgent,
    requests_mock: rq_mock.mocker.Mocker,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    domain_msg: message.Message,
    mocker: plugin.MockerFixture,
    fake_output: None | dict[str, str],
    tmp_path: pathlib.Path,
) -> None:
    mocker.patch(
        "socket.getaddrinfo",
        return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 0))],
    )
    mocker.patch(
        "agent.nmap_wrapper.NmapWrapper.discover_open_ports",
        return_value=["21", "22", "80"],
    )
    mocker.patch.object(domain_scan, "HOSTS_FILE_PATH", str(tmp_path / "hosts"))
    mocker.patch(
        "agent.nmap_wrapper.NmapWrapper.scan_domain",
        return_value=(fake_output, HUMAN_OUTPUT),
    )
    requests_mock.get(
        "https://raw.githubusercontent.com/nmap-scripts/main/test1",
        content=b"test1",
    )
    requests_mock.get(
        "https://raw.githubusercontent.com/nmap-scripts/main/test2",
        content=b"test2",
    )

    nmap_test_agent_with_scripts_arg.process(domain_msg)

    # check string in banner
    assert (
        any(
            m.selector == "v3.asset.domain_name.service"
            and m.data["port"] == 80
            and m.data["schema"] == "http"
            for m in agent_mock
        )
        is True
    )


def testAgentNmapOptions_whenUrlsScriptsGivent_RunScan(
    nmap_test_agent_with_scripts_arg: nmap_agent.NmapAgent,
    requests_mock: rq_mock.mocker.Mocker,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
    fake_output: None | dict[str, str],
    tmp_path: pathlib.Path,
) -> None:
    mocker.patch(
        "socket.getaddrinfo",
        return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 0))],
    )
    mocker.patch(
        "agent.nmap_wrapper.NmapWrapper.discover_open_ports",
        return_value=["21", "22", "80"],
    )
    mocker.patch.object(domain_scan, "HOSTS_FILE_PATH", str(tmp_path / "hosts"))
    mocker.patch(
        "agent.nmap_wrapper.NmapWrapper.scan_domain",
        return_value=(fake_output, HUMAN_OUTPUT),
    )

    requests_mock.get(
        "https://raw.githubusercontent.com/nmap-scripts/main/test1",
        content=b"test1",
    )
    requests_mock.get(
        "https://raw.githubusercontent.com/nmap-scripts/main/test2",
        content=b"test2",
    )
    options = nmap_options.NmapOptions(
        dns_resolution=False,
        ports=nmap_test_agent_with_scripts_arg.args.get("ports"),
        timing_template=nmap_options.TimingTemplate[
            nmap_test_agent_with_scripts_arg.args["timing_template"]
        ],
        scripts=nmap_test_agent_with_scripts_arg.args["scripts"],
        version_detection=True,
    )

    assert all(
        a in options.command_options
        for a in ["-sV", "-n", "-p", "0-65535", "-T5", "-sS", "-Pn", "--script"]
    )


def testAgentNmapOptions_whenUrlsScriptsGivent_RunScan2(
    nmap_test_agent_with_scripts_arg: nmap_agent.NmapAgent,
    requests_mock: rq_mock.mocker.Mocker,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
    fake_output_range: None | dict[str, str],
    tmp_path: pathlib.Path,
) -> None:
    mocker.patch(
        "socket.getaddrinfo",
        return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 0))],
    )
    mocker.patch(
        "agent.nmap_wrapper.NmapWrapper.discover_open_ports",
        return_value=["21", "22", "80"],
    )
    mocker.patch.object(domain_scan, "HOSTS_FILE_PATH", str(tmp_path / "hosts"))
    mocker.patch(
        "agent.nmap_wrapper.NmapWrapper.scan_domain",
        return_value=(fake_output_range, HUMAN_OUTPUT),
    )

    requests_mock.get(
        "https://raw.githubusercontent.com/nmap-scripts/main/test1",
        content=b"test1",
    )
    requests_mock.get(
        "https://raw.githubusercontent.com/nmap-scripts/main/test2",
        content=b"test2",
    )
    options = nmap_options.NmapOptions(
        dns_resolution=False,
        ports=nmap_test_agent_with_scripts_arg.args.get("ports"),
        timing_template=nmap_options.TimingTemplate[
            nmap_test_agent_with_scripts_arg.args["timing_template"]
        ],
        scripts=nmap_test_agent_with_scripts_arg.args["scripts"],
        version_detection=True,
    )

    assert all(
        a in options.command_options
        for a in ["-sV", "-n", "-p", "0-65535", "-T5", "-sS", "-Pn", "--script"]
    )


def testAgentNmap_whenVersionDetectionIntensityIsSet_scansDomainWithVersionIntensity(
    nmap_agent_with_version_detection_intensity_factory: Callable[
        [Any], nmap_agent.NmapAgent
    ],
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    domain_msg: message.Message,
    mocker: plugin.MockerFixture,
    fake_output: None | dict[str, str],
    tmp_path: pathlib.Path,
) -> None:
    mocker.patch(
        "socket.getaddrinfo",
        return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 0))],
    )
    mocker.patch(
        "agent.nmap_wrapper.NmapWrapper.discover_open_ports",
        return_value=["443"],
    )
    mocker.patch.object(domain_scan, "HOSTS_FILE_PATH", str(tmp_path / "hosts"))
    scan_domain_mock = mocker.patch(
        "agent.nmap_wrapper.NmapWrapper.scan_domain",
        autospec=True,
        return_value=(fake_output, HUMAN_OUTPUT),
    )
    test_agent = nmap_agent_with_version_detection_intensity_factory(2)

    test_agent.process(domain_msg)

    command = scan_domain_mock.call_args.args[0]._construct_command_domain(
        "ostorlab.co"
    )
    version_detection_index = command.index("-sV")
    assert command[version_detection_index + 1 : version_detection_index + 3] == [
        "--version-intensity",
        "2",
    ]


def testAgentNmap_whenVersionDetectionIntensityIsNotSet_scansDomainWithoutVersionIntensity(
    nmap_test_agent: nmap_agent.NmapAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    domain_msg: message.Message,
    mocker: plugin.MockerFixture,
    fake_output: None | dict[str, str],
    tmp_path: pathlib.Path,
) -> None:
    mocker.patch(
        "socket.getaddrinfo",
        return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 0))],
    )
    mocker.patch(
        "agent.nmap_wrapper.NmapWrapper.discover_open_ports",
        return_value=["443"],
    )
    mocker.patch.object(domain_scan, "HOSTS_FILE_PATH", str(tmp_path / "hosts"))
    scan_domain_mock = mocker.patch(
        "agent.nmap_wrapper.NmapWrapper.scan_domain",
        autospec=True,
        return_value=(fake_output, HUMAN_OUTPUT),
    )

    nmap_test_agent.process(domain_msg)

    command = scan_domain_mock.call_args.args[0]._construct_command_domain(
        "ostorlab.co"
    )
    assert "-sV" in command
    assert "--version-intensity" not in command


@pytest.mark.parametrize("intensity", [-1, 10])
def testAgentNmap_whenVersionDetectionIntensityIsOutOfRange_raisesValueError(
    nmap_agent_with_version_detection_intensity_factory: Callable[
        [Any], nmap_agent.NmapAgent
    ],
    intensity: int,
) -> None:
    with pytest.raises(ValueError, match="version_detection_intensity"):
        nmap_agent_with_version_detection_intensity_factory(intensity)


def testEmitFingerprints_whenScanFindsBanner_emitsFingerprint(
    nmap_test_agent: nmap_agent.NmapAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    domain_msg: message.Message,
    mocker: plugin.MockerFixture,
    fake_output: None | dict[str, str],
    tmp_path: pathlib.Path,
) -> None:
    """Test when nmap banner agent reports service, fingerprint is sent."""
    mocker.patch(
        "socket.getaddrinfo",
        return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 0))],
    )
    mocker.patch(
        "agent.nmap_wrapper.NmapWrapper.discover_open_ports",
        return_value=["21", "22", "80"],
    )
    mocker.patch.object(domain_scan, "HOSTS_FILE_PATH", str(tmp_path / "hosts"))
    mocker.patch(
        "agent.nmap_wrapper.NmapWrapper.scan_domain",
        return_value=(fake_output, HUMAN_OUTPUT),
    )

    nmap_test_agent.process(domain_msg)

    assert "v3.fingerprint.ip.v4.service.library" in [m.selector for m in agent_mock]
    assert {
        "host": "45.33.32.156",
        "mask": "32",
        "version": 4,
        "service": "nping-echo",
        "port": 9929,
        "protocol": "tcp",
        "library_type": "BACKEND_COMPONENT",
        "library_name": "Dummy Banner 2",
        "detail": "Dummy Banner 2",
    } in [m.data for m in agent_mock]


def testAgentNmapOptions_withMaxNetworkMask_scansEachSubnet(
    nmap_test_agent: nmap_agent.NmapAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    ipv4_msg2: message.Message,
    mocker: plugin.MockerFixture,
    fake_output: None | dict[str, str],
) -> None:
    """Unittest for the full life cycle of the agent : case where the  nmap scan runs without errors,
    the agents emits back messages of type service with banner.
    """
    mocker.patch(
        "agent.nmap_wrapper.NmapWrapper.scan_hosts",
        return_value=(fake_output, HUMAN_OUTPUT),
    )

    nmap_test_agent.settings.args = [
        utils_definitions.Arg(
            name="max_network_mask_ipv4",
            type="number",
            value=json.dumps("32").encode(),
        )
    ]

    nmap_test_agent.process(ipv4_msg2)

    # 4 is count of IPs in a /30.
    assert len(agent_mock) == 7 * 4
    # check string in banner
    assert "Dummy Banner 1" in agent_mock[0].data["banner"]
    assert "Dummy Banner 2" in agent_mock[1].data["banner"]

    # check banner is None for last port
    assert agent_mock[2].data.get("banner", None) is None


def testAgentProcessMessage_whenASubnetIsTargetdAfterABiggerRangeIsPreviouslyScanned_subnetIsNotScanned(
    nmap_test_agent: nmap_agent.NmapAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    ipv4_msg_with_mask: message.Message,
    mocker: plugin.MockerFixture,
) -> None:
    """The agent must not scan subnets if a larger network has been scanned before."""
    mocker.patch(
        "agent.nmap_wrapper.NmapWrapper.scan_hosts",
        return_value=(JSON_OUTPUT, HUMAN_OUTPUT),
    )

    nmap_test_agent.process(ipv4_msg_with_mask)
    # first scan must pass.
    assert len(agent_mock) == 8

    # subnet /27 of /24.
    msg = message.Message.from_data(
        selector="v3.asset.ip.v4",
        data={"version": 4, "host": "10.10.10.0", "mask": "27"},
    )

    nmap_test_agent.process(msg)

    # scan subnet must not send any extra messages.
    assert len(agent_mock) == 8


def testAgentEmitBannerScanDomain_withMultiplehostnames_reportVulnerabilities(
    nmap_test_agent: nmap_agent.NmapAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    domain_msg: message.Message,
    mocker: plugin.MockerFixture,
    fake_output: None | dict[str, str],
    tmp_path: pathlib.Path,
) -> None:
    """Unittest for testing the reporting of vulnerabilities in case multiple hostnames from scan result."""
    mocker.patch(
        "socket.getaddrinfo",
        return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 0))],
    )
    mocker.patch(
        "agent.nmap_wrapper.NmapWrapper.discover_open_ports",
        return_value=["21", "22", "80"],
    )
    mocker.patch.object(domain_scan, "HOSTS_FILE_PATH", str(tmp_path / "hosts"))
    mocker.patch(
        "agent.nmap_wrapper.NmapWrapper.scan_domain",
        return_value=(fake_output, HUMAN_OUTPUT),
    )

    nmap_test_agent.process(domain_msg)

    assert (
        len([msg for msg in agent_mock if msg.selector == "v3.report.vulnerability"])
        == 2
    )


def testNmapAgent_withDomainScopeArgAndLinkMessageNotInScope_targetShouldNotBeScanned(
    agent_mock: list[message.Message],
    nmap_agent_with_scope_arg: nmap_agent.NmapAgent,
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
    fake_output: None | dict[str, str],
    tmp_path: pathlib.Path,
) -> None:
    """Ensure the domain scope argument is enforced, and urls in the scope should be scanned."""
    mocker.patch(
        "socket.getaddrinfo",
        return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 0))],
    )
    mocker.patch(
        "agent.nmap_wrapper.NmapWrapper.discover_open_ports",
        return_value=["21", "22", "80"],
    )
    mocker.patch.object(domain_scan, "HOSTS_FILE_PATH", str(tmp_path / "hosts"))
    del agent_persist_mock
    mocker.patch(
        "agent.nmap_wrapper.NmapWrapper.scan_domain",
        return_value=(fake_output, HUMAN_OUTPUT),
    )
    msg = message.Message.from_data(
        selector="v3.asset.link",
        data={"url": "https://www.google.com", "method": "GET"},
    )

    nmap_agent_with_scope_arg.process(msg)

    assert len(agent_mock) == 0


def testAgentNmapOptions_whenServiceHasProduct_reportsFingerprint(
    nmap_test_agent: nmap_agent.NmapAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    domain_msg: message.Message,
    mocker: plugin.MockerFixture,
    fake_output_product: None | dict[str, str],
    tmp_path: pathlib.Path,
) -> None:
    """Unittest for the full life cycle of the agent : case where the  nmap scan runs without errors,
    the agents emits back messages of type service with banner.
    """
    mocker.patch(
        "socket.getaddrinfo",
        return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 0))],
    )
    mocker.patch(
        "agent.nmap_wrapper.NmapWrapper.discover_open_ports",
        return_value=["21", "22", "80"],
    )
    mocker.patch.object(domain_scan, "HOSTS_FILE_PATH", str(tmp_path / "hosts"))
    mocker.patch(
        "agent.nmap_wrapper.NmapWrapper.scan_domain",
        return_value=(fake_output_product, HUMAN_OUTPUT),
    )

    nmap_test_agent.process(domain_msg)

    # 4 is count of IPs in a /30.
    assert len(agent_mock) == 9
    assert (
        any(
            m.selector == "v3.fingerprint.domain_name.service.library"
            for m in agent_mock
        )
        is True
    )
    assert (
        all(
            m.data.get("schema") is not None and m.data.get("schema") != ""
            for m in agent_mock
            if m.selector == "v3.fingerprint.domain_name.service.library"
        )
        is True
    )
    assert any("F5 BIG" in m.data.get("library_name", "") for m in agent_mock) is True
    assert (
        any(
            m.data.get("detail")
            == "Nmap Detected F5 BIG-IP load balancer http proxy on ostorlab.co"
            for m in agent_mock
        )
        is True
    )
    assert (
        any(
            m.data.get("detail") == "Nmap Detected Apache httpd on ostorlab.co"
            for m in agent_mock
        )
        is True
    )


def testNmapAgent_whenHostIsNotUp_shouldNotRaisAnError(
    nmap_test_agent: nmap_agent.NmapAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    ipv4_msg: message.Message,
    mocker: plugin.MockerFixture,
    fake_output_with_down_host: None | dict[str, str],
) -> None:
    """Unittest for the full life cycle of the agent : case where the  nmap scan runs without errors,
    the agents emits back messages of type service with banner.
    """
    mocker.patch(
        "agent.nmap_wrapper.NmapWrapper.scan_hosts",
        return_value=(fake_output_with_down_host, HUMAN_OUTPUT),
    )

    nmap_test_agent.process(ipv4_msg)

    assert len(agent_mock) == 0


def testNmapAgent_whenDomainIsNotUp_shouldNotRaisAnError(
    nmap_test_agent: nmap_agent.NmapAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    domain_is_down_msg: message.Message,
    mocker: plugin.MockerFixture,
    fake_output_with_down_host: None | dict[str, str],
    tmp_path: pathlib.Path,
) -> None:
    """Unittest for the full life cycle of the agent : case where the  nmap scan runs without errors,
    the agents emits back messages of type service with banner.
    """
    mocker.patch(
        "socket.getaddrinfo",
        return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 0))],
    )
    mocker.patch(
        "agent.nmap_wrapper.NmapWrapper.discover_open_ports",
        return_value=["21", "22", "80"],
    )
    mocker.patch.object(domain_scan, "HOSTS_FILE_PATH", str(tmp_path / "hosts"))
    mocker.patch(
        "agent.nmap_wrapper.NmapWrapper.scan_domain",
        return_value=(fake_output_with_down_host, HUMAN_OUTPUT),
    )

    nmap_test_agent.process(domain_is_down_msg)

    assert len(agent_mock) == 0


def testAgentLifecycle_whenScanRunsWithVpn_shouldConnectToVPN(
    nmap_agent_with_vpn_config_arg: nmap_agent.NmapAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    ipv4_msg: message.Message,
    mocker: plugin.MockerFixture,
) -> None:
    """Unit test for the full life cycle of the agent: case where the  nmap scan runs without errors,
    the agent scans with the vpn, the agent emits back messages of type service, and of type vulnerability.
    """
    exec_cmd_mock = mocker.patch("agent.nmap_agent.NmapAgent._exec_command")
    mocker.patch("builtins.open")
    mocker.patch(
        "agent.nmap_wrapper.NmapWrapper.scan_hosts",
        return_value=(JSON_OUTPUT, HUMAN_OUTPUT),
    )

    nmap_agent_with_vpn_config_arg.start()

    assert " ".join(exec_cmd_mock.call_args_list[0][0][0]) == "wg-quick up wg0"


def testAgentNmap_whenNoHost_agentShouldNotCrash(
    nmap_test_agent: nmap_agent.NmapAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    junk_msg: message.Message,
    mocker: plugin.MockerFixture,
) -> None:
    """Unittest for making sure that the agent not crashing when no host provided."""

    parse_mock = mocker.patch("urllib.parse.urlparse")

    nmap_test_agent.process(junk_msg)

    assert parse_mock.call_count == 0


def testNmapAgentLifecycle_whenIpv6WithHostBits_agentShouldNotCrash(
    nmap_test_agent: nmap_agent.NmapAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    ipv6_msg: message.Message,
    mocker: plugin.MockerFixture,
) -> None:
    """Unit test of nmap agent when ipv6 with host bits is provided, the agent should not crash."""
    mocker.patch(
        "agent.nmap_wrapper.NmapWrapper.scan_hosts",
        return_value=(IPV6_JSON_OUTPUT, IPV6_HUMAN_OUTPUT),
    )

    nmap_test_agent.process(ipv6_msg)

    assert len(agent_mock) == 2
    assert agent_mock[0].selector == "v3.asset.ip.v6.port.service"
    assert agent_mock[1].selector == "v3.report.vulnerability"
    assert agent_mock[1].data["risk_rating"] == "INFO"
    assert agent_mock[1].data["title"] == "Network Port Scan"
    assert (
        "2600:3c01:224a:6e00:f03c:91ff:fe18:bb2f"
        in agent_mock[1].data["technical_detail"]
    )


def testNmapAgent_whenIpv6WithoutMask_agentShouldNotGetStuck(
    nmap_test_agent: nmap_agent.NmapAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    ipv6_msg_without_mask: message.Message,
) -> None:
    """Unit test of nmap agent when ipv6 without mask is provided, the agent should not get stuck."""
    nmap_test_agent.process(ipv6_msg_without_mask)

    assert len(agent_mock) == 0


def testNmapAgent_whenIpv6AboveLimit_agentShouldRaiseError(
    nmap_test_agent: nmap_agent.NmapAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    ipv6_msg_above_limit: message.Message,
) -> None:
    """Unit test of nmap agent when ipv6 above limit is provided, the agent should raise an error."""
    with pytest.raises(ValueError) as error_message:
        nmap_test_agent.process(ipv6_msg_above_limit)

    assert len(agent_mock) == 0
    assert error_message.value.args[0] == "Subnet mask below 112 is not supported"


def testAgentNmap_whenInvalidDomainName_doesNotCrash(
    nmap_test_agent: nmap_agent.NmapAgent,
    agent_mock: list[message.Message],
    invalid_domain_msg: message.Message,
    mocker: plugin.MockerFixture,
) -> None:
    """Unit test for testing agent handling of an invalid domain name."""
    mocker.patch(
        "subprocess.run",
        side_effect=subprocess.CalledProcessError(255, ""),
    )

    nmap_test_agent.process(invalid_domain_msg)

    assert len(agent_mock) == 0


def testAgent_whenServiceWithProductAndVersion_fingerprintMessageShouldHaveLibraryNameAndVersion(
    nmap_test_agent: nmap_agent.NmapAgent,
    agent_mock: list[message.Message],
    ipv4_msg: message.Message,
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
) -> None:
    """Ensure the agents emits the detected library name with its version."""
    del agent_persist_mock
    product_fake_output = {
        "nmaprun": {
            "host": {
                "address": {"@addr": "127.0.0.1", "@addrtype": "ipv4"},
                "ports": {
                    "port": {
                        "@portid": "22",
                        "@protocol": "tcp",
                        "state": {
                            "@state": "open",
                            "@reason": "syn-ack",
                            "@reason_ttl": "0",
                        },
                        "service": {
                            "@name": "ssh",
                            "@product": "OpenSSH",
                            "@version": "7.4",
                            "cpe": "cpe:/a:openbsd:openssh:7.4",
                        },
                    }
                },
            }
        }
    }

    mocker.patch(
        "agent.nmap_wrapper.NmapWrapper.scan_hosts",
        return_value=(product_fake_output, ""),
    )

    nmap_test_agent.process(ipv4_msg)

    assert len(agent_mock) == 3
    assert agent_mock[0].selector == "v3.asset.ip.v4.port.service"
    assert agent_mock[1].selector == "v3.report.vulnerability"
    fingerprint_msg = agent_mock[2]
    assert fingerprint_msg.selector == "v3.fingerprint.ip.v4.service.library"
    assert fingerprint_msg.data["host"] == "127.0.0.1"
    assert fingerprint_msg.data["mask"] == "32"
    assert fingerprint_msg.data["service"] == "ssh"
    assert fingerprint_msg.data["port"] == 22
    assert fingerprint_msg.data["library_name"] == "OpenSSH"
    assert fingerprint_msg.data["library_version"] == "7.4"


def _product_scan_with_cpe(
    address: str, address_type: str, cpe: str | list[str] | None
) -> dict[str, Any]:
    """Nmap scan result of one host with an open OpenSSH port, carrying the given service CPE."""
    service: dict[str, Any] = {
        "@name": "ssh",
        "@product": "OpenSSH",
        "@version": "7.4",
    }
    if cpe is not None:
        service["cpe"] = cpe
    return {
        "nmaprun": {
            "host": {
                "address": {"@addr": address, "@addrtype": address_type},
                "ports": {
                    "port": {
                        "@portid": "22",
                        "@protocol": "tcp",
                        "state": {"@state": "open"},
                        "service": service,
                    }
                },
            }
        }
    }


def testAgent_whenIpv4ServiceHasApplicationCpe_fingerprintMessageCarriesCpe(
    nmap_test_agent: nmap_agent.NmapAgent,
    agent_mock: list[message.Message],
    ipv4_msg: message.Message,
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
) -> None:
    """Ensure the product fingerprint carries the CPE nmap reports for the service."""
    del agent_persist_mock
    mocker.patch(
        "agent.nmap_wrapper.NmapWrapper.scan_hosts",
        return_value=(
            _product_scan_with_cpe("127.0.0.1", "ipv4", "cpe:/a:openbsd:openssh:7.4"),
            "",
        ),
    )

    nmap_test_agent.process(ipv4_msg)

    fingerprints = [
        m for m in agent_mock if m.selector == "v3.fingerprint.ip.v4.service.library"
    ]
    assert len(fingerprints) == 1
    assert fingerprints[0].data["library_name"] == "OpenSSH"
    assert fingerprints[0].data["cpe"] == "cpe:/a:openbsd:openssh:7.4"


def testAgent_whenIpv6ServiceHasSeveralCpes_fingerprintMessageCarriesFirstApplicationCpe(
    nmap_test_agent: nmap_agent.NmapAgent,
    agent_mock: list[message.Message],
    ipv6_msg: message.Message,
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
) -> None:
    """Ensure the first application CPE of the list is used, and OS CPEs are skipped."""
    del agent_persist_mock
    cpes = [
        "cpe:/o:linux:linux_kernel",
        "cpe:/a:openbsd:openssh:8.9p1",
        "cpe:/a:other:thing",
    ]
    mocker.patch(
        "agent.nmap_wrapper.NmapWrapper.scan_hosts",
        return_value=(_product_scan_with_cpe("2001:db8::10", "ipv6", cpes), ""),
    )

    nmap_test_agent.process(ipv6_msg)

    fingerprints = [
        m for m in agent_mock if m.selector == "v3.fingerprint.ip.v6.service.library"
    ]
    assert len(fingerprints) == 1
    assert fingerprints[0].data["cpe"] == "cpe:/a:openbsd:openssh:8.9p1"


@pytest.mark.parametrize(
    "cpe",
    [None, "cpe:/o:linux:linux_kernel", ["cpe:/o:linux:linux_kernel"], []],
    ids=["missing", "os_only", "os_only_list", "empty_list"],
)
def testAgent_whenServiceHasNoApplicationCpe_fingerprintMessageHasNoCpe(
    nmap_test_agent: nmap_agent.NmapAgent,
    agent_mock: list[message.Message],
    ipv4_msg: message.Message,
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
    cpe: str | list[str] | None,
) -> None:
    """Ensure the CPE field stays unset when the service has no application CPE."""
    del agent_persist_mock
    mocker.patch(
        "agent.nmap_wrapper.NmapWrapper.scan_hosts",
        return_value=(_product_scan_with_cpe("127.0.0.1", "ipv4", cpe), ""),
    )

    nmap_test_agent.process(ipv4_msg)

    fingerprints = [
        m for m in agent_mock if m.selector == "v3.fingerprint.ip.v4.service.library"
    ]
    assert len(fingerprints) == 1
    assert "cpe" not in fingerprints[0].data


def testAgent_whenPortHasBannerAndHostHasOs_onlyProductFingerprintCarriesCpe(
    nmap_test_agent: nmap_agent.NmapAgent,
    agent_mock: list[message.Message],
    ipv4_msg: message.Message,
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
) -> None:
    """Ensure the banner and OS fingerprints never carry a CPE."""
    del agent_persist_mock
    scan = _product_scan_with_cpe("127.0.0.1", "ipv4", "cpe:/a:openbsd:openssh:7.4")
    scan["nmaprun"]["host"]["ports"]["port"]["script"] = {
        "@id": "banner",
        "@output": "SSH-2.0-OpenSSH_7.4",
    }
    scan["nmaprun"]["host"]["os"] = {
        "osmatch": [
            {
                "@name": "Microsoft Windows 10 1511",
                "@accuracy": "88",
                "@line": "69505",
                "osclass": {
                    "@type": "specialized",
                    "@vendor": "Microsoft",
                    "@osfamily": "Windows",
                    "@osgen": "10",
                    "@accuracy": "88",
                    "cpe": "cpe:/o:microsoft:windows_10:1511",
                },
            }
        ]
    }
    mocker.patch("agent.nmap_wrapper.NmapWrapper.scan_hosts", return_value=(scan, ""))

    nmap_test_agent.process(ipv4_msg)

    cpe_by_library = {
        m.data["library_name"]: m.data.get("cpe")
        for m in agent_mock
        if m.selector == "v3.fingerprint.ip.v4.service.library"
    }
    assert cpe_by_library == {
        "OpenSSH": "cpe:/a:openbsd:openssh:7.4",
        "SSH-2.0-OpenSSH_7.4": None,
        "Windows": None,
    }


def testAgentScanDomain_whenServicesHaveCpe_fingerprintsCarryCpe(
    nmap_test_agent: nmap_agent.NmapAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    domain_msg: message.Message,
    scan_of_each_domain_address: mock.MagicMock,
) -> None:
    """Ensure the domain and IP product fingerprints carry the service CPE unchanged."""
    nmap_test_agent.process(domain_msg)

    domain_fingerprints = [
        m
        for m in agent_mock
        if m.selector == "v3.fingerprint.domain_name.service.library"
    ]
    ip_fingerprints = [
        m
        for m in agent_mock
        if m.selector
        in {
            "v3.fingerprint.ip.v4.service.library",
            "v3.fingerprint.ip.v6.service.library",
        }
    ]
    assert len(domain_fingerprints) == 2
    assert len(ip_fingerprints) == 6
    assert all(
        m.data["cpe"] == "cpe:/a:igor_sysoev:nginx"
        for m in domain_fingerprints + ip_fingerprints
    )


def testAgentScanDomain_whenServicesHaveNoCpe_domainFingerprintsHaveNoCpe(
    nmap_test_agent: nmap_agent.NmapAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    domain_msg: message.Message,
    scan_of_each_domain_address: mock.MagicMock,
    fake_output_domain_addresses: dict[str, Any],
) -> None:
    """Ensure a service without CPE yields a domain fingerprint with the field unset."""
    for host in fake_output_domain_addresses["nmaprun"]["host"]:
        for port in host["ports"]["port"]:
            del port["service"]["cpe"]

    nmap_test_agent.process(domain_msg)

    domain_fingerprints = [
        m
        for m in agent_mock
        if m.selector == "v3.fingerprint.domain_name.service.library"
    ]
    assert len(domain_fingerprints) == 2
    assert all("cpe" not in m.data for m in domain_fingerprints)


def testAgent_whenHostHaveOs_fingerprintMessageShouldHaveOs(
    nmap_test_agent: nmap_agent.NmapAgent,
    agent_mock: list[message.Message],
    ipv4_msg: message.Message,
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
) -> None:
    """Ensure the agent fingerprint OS."""
    del agent_persist_mock
    product_fake_output = {
        "nmaprun": {
            "host": {
                "address": {"@addr": "127.0.0.1", "@addrtype": "ipv4"},
                "ports": {
                    "port": {
                        "@portid": "22",
                        "@protocol": "tcp",
                        "state": {
                            "@state": "open",
                            "@reason": "syn-ack",
                            "@reason_ttl": "0",
                        },
                        "service": {
                            "@name": "ssh",
                            "@product": "OpenSSH",
                            "@version": "7.4",
                            "cpe": "cpe:/a:openbsd:openssh:7.4",
                        },
                    }
                },
                "os": {
                    "osmatch": [
                        {
                            "@name": "Microsoft Windows 10 1511",
                            "@accuracy": "88",
                            "@line": "69505",
                            "osclass": {
                                "@type": "specialized",
                                "@vendor": "Microsoft",
                                "@osfamily": "Windows",
                                "@osgen": "10",
                                "@accuracy": "88",
                                "cpe": "cpe:/o:microsoft:windows_10:1511",
                            },
                        }
                    ]
                },
            }
        }
    }

    mocker.patch(
        "agent.nmap_wrapper.NmapWrapper.scan_hosts",
        return_value=(product_fake_output, ""),
    )

    nmap_test_agent.process(ipv4_msg)

    assert len(agent_mock) == 4
    assert agent_mock[0].selector == "v3.asset.ip.v4.port.service"
    assert agent_mock[1].selector == "v3.report.vulnerability"
    fingerprint_msg = agent_mock[2]
    assert fingerprint_msg.selector == "v3.fingerprint.ip.v4.service.library"
    assert fingerprint_msg.data["host"] == "127.0.0.1"
    assert fingerprint_msg.data["library_name"] == "Windows"
    assert fingerprint_msg.data["library_version"] == "10"


def testAgent_whenOsClassIsList_fingerprintMessageShouldHaveOs(
    nmap_test_agent: nmap_agent.NmapAgent,
    agent_mock: list[message.Message],
    ipv4_msg: message.Message,
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
) -> None:
    """Ensure the agent handle osclass when it's a list."""
    del agent_persist_mock
    product_fake_output = {
        "nmaprun": {
            "host": {
                "address": {"@addr": "127.0.0.1", "@addrtype": "ipv4"},
                "ports": {
                    "port": {
                        "@portid": "22",
                        "@protocol": "tcp",
                        "state": {
                            "@state": "open",
                            "@reason": "syn-ack",
                            "@reason_ttl": "0",
                        },
                        "service": {
                            "@name": "ssh",
                            "@product": "OpenSSH",
                            "@version": "7.4",
                            "cpe": "cpe:/a:openbsd:openssh:7.4",
                        },
                    }
                },
                "os": {
                    "osmatch": [
                        [
                            {
                                "@name": "Microsoft Windows 10 1511",
                                "@accuracy": "88",
                                "@line": "69505",
                                "osclass": [
                                    {
                                        "@type": "specialized",
                                        "@vendor": "Microsoft",
                                        "@osfamily": "Windows",
                                        "@osgen": "10",
                                        "@accuracy": "88",
                                        "cpe": "cpe:/o:microsoft:windows_10:1511",
                                    }
                                ],
                            }
                        ]
                    ]
                },
            }
        }
    }

    mocker.patch(
        "agent.nmap_wrapper.NmapWrapper.scan_hosts",
        return_value=(product_fake_output, ""),
    )

    nmap_test_agent.process(ipv4_msg)

    assert len(agent_mock) == 4
    assert agent_mock[0].selector == "v3.asset.ip.v4.port.service"
    assert agent_mock[1].selector == "v3.report.vulnerability"
    fingerprint_msg = agent_mock[2]
    assert fingerprint_msg.selector == "v3.fingerprint.ip.v4.service.library"
    assert fingerprint_msg.data["host"] == "127.0.0.1"
    assert fingerprint_msg.data["library_name"] == "Windows"
    assert fingerprint_msg.data["library_version"] == "10"


def testAgent_whenOsMatchIsEmptyList_fingerprintMessageShouldHaveOs(
    nmap_test_agent: nmap_agent.NmapAgent,
    agent_mock: list[message.Message],
    ipv4_msg: message.Message,
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
) -> None:
    """Ensure the agent handle osmatch when it's an empty list."""
    del agent_persist_mock
    product_fake_output = {
        "nmaprun": {
            "host": {
                "address": {"@addr": "127.0.0.1", "@addrtype": "ipv4"},
                "ports": {
                    "port": {
                        "@portid": "22",
                        "@protocol": "tcp",
                        "state": {
                            "@state": "open",
                            "@reason": "syn-ack",
                            "@reason_ttl": "0",
                        },
                        "service": {
                            "@name": "ssh",
                            "@product": "OpenSSH",
                            "@version": "7.4",
                            "cpe": "cpe:/a:openbsd:openssh:7.4",
                        },
                    }
                },
                "os": {"osmatch": []},
            }
        }
    }

    mocker.patch(
        "agent.nmap_wrapper.NmapWrapper.scan_hosts",
        return_value=(product_fake_output, ""),
    )

    nmap_test_agent.process(ipv4_msg)

    assert len(agent_mock) == 3


def testAgent_whenOsMatchIsList_fingerprintMessageShouldHaveOs(
    nmap_test_agent: nmap_agent.NmapAgent,
    agent_mock: list[message.Message],
    ipv4_msg: message.Message,
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
) -> None:
    """Ensure the agent handle osmatch when it's a list."""
    del agent_persist_mock
    product_fake_output = {
        "nmaprun": {
            "host": {
                "address": {"@addr": "127.0.0.1", "@addrtype": "ipv4"},
                "ports": {
                    "port": {
                        "@portid": "22",
                        "@protocol": "tcp",
                        "state": {
                            "@state": "open",
                            "@reason": "syn-ack",
                            "@reason_ttl": "0",
                        },
                        "service": {
                            "@name": "ssh",
                            "@product": "OpenSSH",
                            "@version": "7.4",
                            "cpe": "cpe:/a:openbsd:openssh:7.4",
                        },
                    }
                },
                "os": {
                    "osmatch": [
                        [
                            {
                                "@name": "Microsoft Windows 10 1511",
                                "@accuracy": "88",
                                "@line": "69505",
                                "osclass": [],
                            }
                        ]
                    ]
                },
            }
        }
    }

    mocker.patch(
        "agent.nmap_wrapper.NmapWrapper.scan_hosts",
        return_value=(product_fake_output, ""),
    )

    nmap_test_agent.process(ipv4_msg)

    assert len(agent_mock) == 3


def testAgentNmap_withOSFingerprintCrash1_noException(
    nmap_test_agent: nmap_agent.NmapAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    ipv4_msg2: message.Message,
    mocker: plugin.MockerFixture,
    fake_crash_1_output: None | dict[str, str],
) -> None:
    """Unittest for the full life cycle of the agent : case where the  nmap scan runs without errors,
    the agents emits back messages of type service with banner.
    """
    mocker.patch(
        "agent.nmap_wrapper.NmapWrapper.scan_hosts",
        return_value=(fake_crash_1_output, HUMAN_OUTPUT),
    )

    nmap_test_agent.settings.args = [
        utils_definitions.Arg(
            name="max_network_mask_ipv4",
            type="number",
            value=json.dumps("32").encode(),
        )
    ]

    nmap_test_agent.process(ipv4_msg2)

    # The host reports no open ports (only extraports filtered), so no finding is emitted
    # and the agent completes without crashing.
    assert len(agent_mock) == 0


def testAgentNmap_withOSFingerprintCrash2_noException(
    nmap_test_agent: nmap_agent.NmapAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    ipv4_msg2: message.Message,
    mocker: plugin.MockerFixture,
    fake_crash_2_output: None | dict[str, str],
) -> None:
    """Unittest for the full life cycle of the agent : case where the  nmap scan runs without errors,
    the agents emits back messages of type service with banner.
    """
    mocker.patch(
        "agent.nmap_wrapper.NmapWrapper.scan_hosts",
        return_value=(fake_crash_2_output, HUMAN_OUTPUT),
    )

    nmap_test_agent.settings.args = [
        utils_definitions.Arg(
            name="max_network_mask_ipv4",
            type="number",
            value=json.dumps("32").encode(),
        )
    ]

    nmap_test_agent.process(ipv4_msg2)

    assert len(agent_mock) > 0


def testAgentLifecycle_whenTCPWrappedService_emitsNoService(
    nmap_test_agent: nmap_agent.NmapAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    ipv4_msg: message.Message,
    mocker: plugin.MockerFixture,
) -> None:
    """Check `tcpwrapped` services are not emitted."""
    json_output = {
        "nmaprun": {
            "host": {
                "address": {"@addr": "127.0.0.1", "@addrtype": "ipv4"},
                "ports": {
                    "port": {
                        "@portid": "222",
                        "@protocol": "tcp",
                        "state": {"@state": "open"},
                        "service": {"@name": "tcpwrapped"},
                    }
                },
            }
        }
    }

    mocker.patch(
        "agent.nmap_wrapper.NmapWrapper.scan_hosts",
        return_value=(json_output, HUMAN_OUTPUT),
    )

    nmap_test_agent.process(ipv4_msg)

    assert len(agent_mock) > 0
    assert "tcpwrapped" not in [m.data.get("service") for m in agent_mock]


def testAgentLifecycle_whenDomainTCPWrappedService_emitsNoService(
    nmap_test_agent: nmap_agent.NmapAgent,
    agent_mock: list[message.Message],
    domain_msg: message.Message,
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
) -> None:
    """Ensure the agent handle osmatch when it's a list."""
    del agent_persist_mock
    product_fake_output = {
        "nmaprun": {
            "host": {
                "address": {"@addr": "127.0.0.1", "@addrtype": "ipv4"},
                "ports": {
                    "port": {
                        "@portid": "22",
                        "@protocol": "tcp",
                        "state": {
                            "@state": "open",
                            "@reason": "syn-ack",
                            "@reason_ttl": "0",
                        },
                        "service": {
                            "@name": "tcpwrapped",
                        },
                    }
                },
                "os": {
                    "osmatch": [
                        [
                            {
                                "@name": "Microsoft Windows 10 1511",
                                "@accuracy": "88",
                                "@line": "69505",
                                "osclass": [],
                            }
                        ]
                    ]
                },
            }
        }
    }

    mocker.patch(
        "agent.nmap_wrapper.NmapWrapper.scan_hosts",
        return_value=(product_fake_output, ""),
    )

    nmap_test_agent.process(domain_msg)

    assert len(agent_mock) == 0


def testAgentNmapOptions_whenServiceHasNoProduct_reportsFingerprint(
    nmap_test_agent: nmap_agent.NmapAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    domain_msg: message.Message,
    mocker: plugin.MockerFixture,
    fake_output_product: None | dict[str, str],
    tmp_path: pathlib.Path,
) -> None:
    """In case service in the scan results does not have a product field,
    emit nothing instead of emitting blank entry.
    """
    mocker.patch(
        "socket.getaddrinfo",
        return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 0))],
    )
    mocker.patch(
        "agent.nmap_wrapper.NmapWrapper.discover_open_ports",
        return_value=["21", "22", "80"],
    )
    mocker.patch.object(domain_scan, "HOSTS_FILE_PATH", str(tmp_path / "hosts"))
    mocker.patch(
        "agent.nmap_wrapper.NmapWrapper.scan_domain",
        return_value=(SCAN_RESULT_NO_PRODUCT, HUMAN_OUTPUT),
    )

    nmap_test_agent.process(domain_msg)

    assert any("fingerprint" in msg.selector for msg in agent_mock) is False


def testAgentNmapOptions_whenNmaprunHostIsList_noCrash(
    nmap_test_agent: nmap_agent.NmapAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    domain_msg: message.Message,
    mocker: plugin.MockerFixture,
    tmp_path: pathlib.Path,
) -> None:
    """Test host in scan results is a list instead of a dict, the agent should not
    crash, instead it completes its emitting process for each of the hosts in the host list."""
    mocker.patch(
        "socket.getaddrinfo",
        return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 0))],
    )
    mocker.patch(
        "agent.nmap_wrapper.NmapWrapper.discover_open_ports",
        return_value=["21", "22", "80"],
    )
    mocker.patch.object(domain_scan, "HOSTS_FILE_PATH", str(tmp_path / "hosts"))
    mocker.patch(
        "agent.nmap_wrapper.NmapWrapper.scan_domain",
        return_value=(SCAN_RESULT_HOST_AS_LIST, HUMAN_OUTPUT),
    )

    nmap_test_agent.process(domain_msg)

    # 2 domain services + 2 port services precede the per-host network scan findings.
    network_scan_finding = agent_mock[4].data
    assert "title" in network_scan_finding
    assert "technical_detail" in network_scan_finding
    assert "14.242.111.45" in network_scan_finding["technical_detail"]
    assert {
        "host": "14.242.111.45",
        "version": 4,
        "port": 80,
        "protocol": "tcp",
        "state": "open",
        "service": "http",
    } in [msg.data for msg in agent_mock]
    # The second host (15.108.1336.631) reports no open ports, so it emits no network
    # scan finding. 2 domain services, 2 port services, 1 network scan finding, 2 ip service
    # library fingerprints and 2 domain service library fingerprints: each service is emitted once.
    assert len(agent_mock) == 9


def testAgentNmap_whenApiSchemaMessage_shouldScanDomain(
    nmap_test_agent: nmap_agent.NmapAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    api_schema_msg: message.Message,
    mocker: plugin.MockerFixture,
    fake_output: None | dict[str, str],
    tmp_path: pathlib.Path,
) -> None:
    """Test that the agent processes api_schema messages and scans the domain."""
    mocker.patch(
        "socket.getaddrinfo",
        return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 0))],
    )
    mocker.patch(
        "agent.nmap_wrapper.NmapWrapper.discover_open_ports",
        return_value=["21", "22", "80"],
    )
    mocker.patch.object(domain_scan, "HOSTS_FILE_PATH", str(tmp_path / "hosts"))
    mocker.patch(
        "agent.nmap_wrapper.NmapWrapper.scan_domain",
        return_value=(fake_output, HUMAN_OUTPUT),
    )

    nmap_test_agent.process(api_schema_msg)

    assert (
        any("v3.asset.domain_name.service" in msg.selector for msg in agent_mock)
        is True
    )
    assert any("v3.report.vulnerability" in msg.selector for msg in agent_mock) is True


def testAgentNmap_whenSameApiSchemaReceivedTwice_shouldScanOnce(
    nmap_test_agent: nmap_agent.NmapAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    api_schema_msg: message.Message,
    mocker: plugin.MockerFixture,
    fake_output: None | dict[str, str],
    tmp_path: pathlib.Path,
) -> None:
    """Test that duplicate api_schema messages are only processed once."""
    mocker.patch(
        "socket.getaddrinfo",
        return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 0))],
    )
    mocker.patch(
        "agent.nmap_wrapper.NmapWrapper.discover_open_ports",
        return_value=["21", "22", "80"],
    )
    mocker.patch.object(domain_scan, "HOSTS_FILE_PATH", str(tmp_path / "hosts"))
    mock_scan = mocker.patch(
        "agent.nmap_wrapper.NmapWrapper.scan_domain",
        return_value=(fake_output, HUMAN_OUTPUT),
    )

    nmap_test_agent.process(api_schema_msg)
    nmap_test_agent.process(api_schema_msg)

    # Should only scan once
    assert mock_scan.call_count == 1


def testNmapAgent_withUrlsScopeArgAndDomainInScope_domainIsScanned(
    agent_mock: list[message.Message],
    nmap_agent_with_scope_urls_arg: nmap_agent.NmapAgent,
    domain_msg: message.Message,
    mocker: plugin.MockerFixture,
    fake_output: None | dict[str, str],
    tmp_path: pathlib.Path,
) -> None:
    """Ensure a domain name matching the URLs scope is scanned."""
    mocker.patch(
        "socket.getaddrinfo",
        return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 0))],
    )
    mocker.patch(
        "agent.nmap_wrapper.NmapWrapper.discover_open_ports",
        return_value=["21", "22", "80"],
    )
    mocker.patch.object(domain_scan, "HOSTS_FILE_PATH", str(tmp_path / "hosts"))
    scan_domain_mock = mocker.patch(
        "agent.nmap_wrapper.NmapWrapper.scan_domain",
        return_value=(fake_output, HUMAN_OUTPUT),
    )

    nmap_agent_with_scope_urls_arg.process(domain_msg)

    assert scan_domain_mock.call_count == 1
    assert scan_domain_mock.call_args.kwargs["domain_name"] == "ostorlab.co"


def testNmapAgent_withUrlsScopeArgAndDomainNotInScope_domainIsNotScanned(
    agent_mock: list[message.Message],
    nmap_agent_with_scope_urls_arg: nmap_agent.NmapAgent,
    mocker: plugin.MockerFixture,
    fake_output: None | dict[str, str],
    tmp_path: pathlib.Path,
) -> None:
    """Ensure a domain name outside the URLs scope is not scanned."""
    mocker.patch(
        "socket.getaddrinfo",
        return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 0))],
    )
    mocker.patch(
        "agent.nmap_wrapper.NmapWrapper.discover_open_ports",
        return_value=["21", "22", "80"],
    )
    mocker.patch.object(domain_scan, "HOSTS_FILE_PATH", str(tmp_path / "hosts"))
    scan_domain_mock = mocker.patch(
        "agent.nmap_wrapper.NmapWrapper.scan_domain",
        return_value=(fake_output, HUMAN_OUTPUT),
    )
    msg = message.Message.from_data(
        selector="v3.asset.domain_name", data={"name": "google.com"}
    )

    nmap_agent_with_scope_urls_arg.process(msg)

    assert scan_domain_mock.call_count == 0
    assert len(agent_mock) == 0


def testNmapAgent_withUrlsScopeArgAndLinkInScope_linkDomainIsScanned(
    agent_mock: list[message.Message],
    nmap_agent_with_scope_urls_arg: nmap_agent.NmapAgent,
    link_msg: message.Message,
    mocker: plugin.MockerFixture,
    fake_output: None | dict[str, str],
    tmp_path: pathlib.Path,
) -> None:
    """Ensure a link matching the URLs scope is scanned."""
    mocker.patch(
        "socket.getaddrinfo",
        return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 0))],
    )
    mocker.patch(
        "agent.nmap_wrapper.NmapWrapper.discover_open_ports",
        return_value=["21", "22", "80"],
    )
    mocker.patch.object(domain_scan, "HOSTS_FILE_PATH", str(tmp_path / "hosts"))
    scan_domain_mock = mocker.patch(
        "agent.nmap_wrapper.NmapWrapper.scan_domain",
        return_value=(fake_output, HUMAN_OUTPUT),
    )

    nmap_agent_with_scope_urls_arg.process(link_msg)

    assert scan_domain_mock.call_count == 1
    assert scan_domain_mock.call_args.kwargs["domain_name"] == "test.ostorlab.co"


def testNmapAgent_withUrlsScopeArgAndLinkNotInScope_linkDomainIsNotScanned(
    agent_mock: list[message.Message],
    nmap_agent_with_scope_urls_arg: nmap_agent.NmapAgent,
    mocker: plugin.MockerFixture,
    fake_output: None | dict[str, str],
    tmp_path: pathlib.Path,
) -> None:
    """Ensure a link outside the URLs scope is not scanned."""
    mocker.patch(
        "socket.getaddrinfo",
        return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 0))],
    )
    mocker.patch(
        "agent.nmap_wrapper.NmapWrapper.discover_open_ports",
        return_value=["21", "22", "80"],
    )
    mocker.patch.object(domain_scan, "HOSTS_FILE_PATH", str(tmp_path / "hosts"))
    scan_domain_mock = mocker.patch(
        "agent.nmap_wrapper.NmapWrapper.scan_domain",
        return_value=(fake_output, HUMAN_OUTPUT),
    )
    msg = message.Message.from_data(
        selector="v3.asset.link",
        data={"url": "https://www.google.com", "method": "GET"},
    )

    nmap_agent_with_scope_urls_arg.process(msg)

    assert scan_domain_mock.call_count == 0
    assert len(agent_mock) == 0


def testNmapAgent_withUrlsScopeArgAndApiSchemaNotInScope_endpointIsNotScanned(
    agent_mock: list[message.Message],
    nmap_agent_with_scope_urls_arg: nmap_agent.NmapAgent,
    api_schema_msg: message.Message,
    mocker: plugin.MockerFixture,
    fake_output: None | dict[str, str],
    tmp_path: pathlib.Path,
) -> None:
    """Ensure an API schema whose endpoint is outside the URLs scope is not scanned."""
    mocker.patch(
        "socket.getaddrinfo",
        return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 0))],
    )
    mocker.patch(
        "agent.nmap_wrapper.NmapWrapper.discover_open_ports",
        return_value=["21", "22", "80"],
    )
    mocker.patch.object(domain_scan, "HOSTS_FILE_PATH", str(tmp_path / "hosts"))
    scan_domain_mock = mocker.patch(
        "agent.nmap_wrapper.NmapWrapper.scan_domain",
        return_value=(fake_output, HUMAN_OUTPUT),
    )

    nmap_agent_with_scope_urls_arg.process(api_schema_msg)

    assert scan_domain_mock.call_count == 0
    assert len(agent_mock) == 0


def testNmapAgent_withUrlsScopeArgAndApiSchemaInScope_endpointIsScanned(
    agent_mock: list[message.Message],
    nmap_agent_with_scope_urls_arg: nmap_agent.NmapAgent,
    mocker: plugin.MockerFixture,
    fake_output: None | dict[str, str],
    tmp_path: pathlib.Path,
) -> None:
    """Ensure an API schema whose endpoint matches the URLs scope is scanned."""
    mocker.patch(
        "socket.getaddrinfo",
        return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 0))],
    )
    mocker.patch(
        "agent.nmap_wrapper.NmapWrapper.discover_open_ports",
        return_value=["21", "22", "80"],
    )
    mocker.patch.object(domain_scan, "HOSTS_FILE_PATH", str(tmp_path / "hosts"))
    scan_domain_mock = mocker.patch(
        "agent.nmap_wrapper.NmapWrapper.scan_domain",
        return_value=(fake_output, HUMAN_OUTPUT),
    )
    msg = message.Message.from_data(
        selector="v3.asset.file.api_schema",
        data={
            "endpoint_url": "https://api.ostorlab.co/v1/users",
            "schema_type": "openapi",
        },
    )

    nmap_agent_with_scope_urls_arg.process(msg)

    assert scan_domain_mock.call_count == 1
    assert scan_domain_mock.call_args.kwargs["domain_name"] == "api.ostorlab.co"


def testNmapAgent_withUrlsScopeArgAndIpMessage_ipIsScanned(
    agent_mock: list[message.Message],
    nmap_agent_with_scope_urls_arg: nmap_agent.NmapAgent,
    ipv4_msg: message.Message,
    mocker: plugin.MockerFixture,
    fake_output: None | dict[str, str],
) -> None:
    """Ensure the URLs scope does not apply to IP messages."""
    scan_hosts_mock = mocker.patch(
        "agent.nmap_wrapper.NmapWrapper.scan_hosts",
        return_value=(fake_output, HUMAN_OUTPUT),
    )

    nmap_agent_with_scope_urls_arg.process(ipv4_msg)

    assert scan_hosts_mock.call_count == 1


def testNmapAgent_withEmptyUrlsScopeArg_domainIsScanned(
    agent_mock: list[message.Message],
    nmap_agent_with_empty_scope_urls_arg: nmap_agent.NmapAgent,
    domain_msg: message.Message,
    mocker: plugin.MockerFixture,
    fake_output: None | dict[str, str],
    tmp_path: pathlib.Path,
) -> None:
    """Ensure an empty URLs scope does not filter domain names."""
    mocker.patch(
        "socket.getaddrinfo",
        return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 0))],
    )
    mocker.patch(
        "agent.nmap_wrapper.NmapWrapper.discover_open_ports",
        return_value=["21", "22", "80"],
    )
    mocker.patch.object(domain_scan, "HOSTS_FILE_PATH", str(tmp_path / "hosts"))
    scan_domain_mock = mocker.patch(
        "agent.nmap_wrapper.NmapWrapper.scan_domain",
        return_value=(fake_output, HUMAN_OUTPUT),
    )

    nmap_agent_with_empty_scope_urls_arg.process(domain_msg)

    assert scan_domain_mock.call_count == 1
    assert scan_domain_mock.call_args.kwargs["domain_name"] == "ostorlab.co"


def testNmapAgent_withInvalidUrlsScopeArg_domainIsNotScanned(
    agent_mock: list[message.Message],
    nmap_agent_with_invalid_scope_urls_arg: nmap_agent.NmapAgent,
    domain_msg: message.Message,
    mocker: plugin.MockerFixture,
    fake_output: None | dict[str, str],
    tmp_path: pathlib.Path,
) -> None:
    """Ensure an invalid URLs scope regex skips the target without crashing."""
    mocker.patch(
        "socket.getaddrinfo",
        return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 0))],
    )
    mocker.patch(
        "agent.nmap_wrapper.NmapWrapper.discover_open_ports",
        return_value=["21", "22", "80"],
    )
    mocker.patch.object(domain_scan, "HOSTS_FILE_PATH", str(tmp_path / "hosts"))
    scan_domain_mock = mocker.patch(
        "agent.nmap_wrapper.NmapWrapper.scan_domain",
        return_value=(fake_output, HUMAN_OUTPUT),
    )

    nmap_agent_with_invalid_scope_urls_arg.process(domain_msg)

    assert scan_domain_mock.call_count == 0
    assert len(agent_mock) == 0


def testAgentLifecycle_whenScanHasMultipleHosts_emitsEachServiceOnceForItsHost(
    nmap_test_agent: nmap_agent.NmapAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    ipv4_msg: message.Message,
    mocker: plugin.MockerFixture,
    fake_output_multi_host: dict[str, Any],
) -> None:
    """Ensure a scan result with several up hosts emits each (host, port) service exactly once,
    attributed to the host that exposes it, and one network scan finding per host."""
    mocker.patch(
        "agent.nmap_wrapper.NmapWrapper.scan_hosts",
        return_value=(fake_output_multi_host, HUMAN_OUTPUT),
    )

    nmap_test_agent.process(ipv4_msg)

    services = [
        (m.data["host"], m.data["port"])
        for m in agent_mock
        if m.selector == "v3.asset.ip.v4.port.service"
    ]
    assert sorted(services) == [
        ("10.0.0.1", 22),
        ("10.0.0.1", 80),
        ("10.0.0.2", 443),
        ("10.0.0.3", 21),
    ]
    findings_hosts = [
        m.data["vulnerability_location"]["ipv4"]["host"]
        for m in agent_mock
        if m.selector == "v3.report.vulnerability"
    ]
    assert sorted(findings_hosts) == ["10.0.0.1", "10.0.0.2", "10.0.0.3"]
    # 4 services, 3 network scan findings, 1 OS fingerprint and 6 service library fingerprints.
    assert len(agent_mock) == 14


def testAgentLifecycle_whenScanHasMultipleHosts_emitsEachFingerprintOnceForItsHost(
    nmap_test_agent: nmap_agent.NmapAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    ipv4_msg: message.Message,
    mocker: plugin.MockerFixture,
    fake_output_multi_host: dict[str, Any],
) -> None:
    """Ensure a scan result with several up hosts emits each service library fingerprint exactly
    once, attributed to the host that exposes it, and the OS fingerprint only for its host."""
    mocker.patch(
        "agent.nmap_wrapper.NmapWrapper.scan_hosts",
        return_value=(fake_output_multi_host, HUMAN_OUTPUT),
    )

    nmap_test_agent.process(ipv4_msg)

    fingerprints = [
        m.data
        for m in agent_mock
        if m.selector == "v3.fingerprint.ip.v4.service.library"
    ]
    service_libraries = [
        (fp["host"], fp["port"], fp["library_name"])
        for fp in fingerprints
        if fp["library_type"] == "BACKEND_COMPONENT"
    ]
    assert sorted(service_libraries) == [
        ("10.0.0.1", 22, "OpenSSH"),
        ("10.0.0.1", 80, "Host 1 Banner"),
        ("10.0.0.1", 80, "nginx"),
        ("10.0.0.2", 443, "Apache httpd"),
        ("10.0.0.3", 21, "220 (vsFTPd 3.0.5)"),
        ("10.0.0.3", 21, "vsftpd"),
    ]
    os_fingerprints = [
        (fp["host"], fp["library_name"])
        for fp in fingerprints
        if fp["library_type"] == "OS"
    ]
    assert os_fingerprints == [("10.0.0.2", "Linux")]


def testGetHostServices_whenMaterialized_yieldsDistinctDictPerPort(
    fake_output_multi_host: dict[str, Any],
) -> None:
    """Ensure materializing the generator keeps one independent dict per port, not N references
    to a single dict holding the last port's data."""
    host = fake_output_multi_host["nmaprun"]["host"][0]

    services = list(generators.get_host_services(host))

    assert [(s["host"], s["port"], s["service"]) for s in services] == [
        ("10.0.0.1", 22, "ssh"),
        ("10.0.0.1", 80, "http"),
    ]
    assert services[0] is not services[1]


def testNmapAgent_whenDomainsShareAnIp_discoversPortsOnceAndScansOnlyOpenPorts(
    nmap_test_agent: nmap_agent.NmapAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
    fake_output: None | dict[str, str],
    tmp_path: pathlib.Path,
) -> None:
    """Domains resolving to the same IP run the port discovery once, then each domain runs the
    service scan on the cached open ports only."""
    mocker.patch.object(domain_scan, "HOSTS_FILE_PATH", str(tmp_path / "hosts"))
    mocker.patch(
        "socket.getaddrinfo",
        return_value=[
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("35.219.200.16", 0)),
        ],
    )
    discover_mock = mocker.patch(
        "agent.nmap_wrapper.NmapWrapper.discover_open_ports",
        return_value=["80", "443"],
    )
    scan_domain_mock = mocker.patch(
        "agent.nmap_wrapper.NmapWrapper.scan_domain",
        return_value=(fake_output, HUMAN_OUTPUT),
    )
    wrapper_init_spy = mocker.spy(nmap_wrapper.NmapWrapper, "__init__")

    nmap_test_agent.process(
        message.Message.from_data(
            selector="v3.asset.domain_name", data={"name": "a.hosted.app"}
        )
    )
    nmap_test_agent.process(
        message.Message.from_data(
            selector="v3.asset.domain_name", data={"name": "b.hosted.app"}
        )
    )

    assert discover_mock.call_count == 1
    assert discover_mock.call_args.kwargs["host"] == "35.219.200.16"
    assert [c.kwargs["domain_name"] for c in scan_domain_mock.call_args_list] == [
        "a.hosted.app",
        "b.hosted.app",
    ]
    assert all(c.kwargs["is_ipv6"] is False for c in scan_domain_mock.call_args_list)
    discovery_options = wrapper_init_spy.call_args_list[0].kwargs["options"]
    assert discovery_options.version_detection is False
    assert discovery_options.script_default is False
    assert discovery_options.scripts is None
    assert discovery_options.os_detection is False
    service_scan_options = [
        c.kwargs["options"] for c in wrapper_init_spy.call_args_list[1:]
    ]
    assert [o.ports for o in service_scan_options] == ["80,443", "80,443"]
    assert all(o.no_ping is True for o in service_scan_options) is True
    assert all(o.top_ports is None for o in service_scan_options) is True
    assert (
        nmap_test_agent.hash_get(domain_scan.OPEN_PORTS_CACHE_KEY, "35.219.200.16")
        == b"80,443"
    )
    assert any(m.selector == "v3.asset.domain_name.service" for m in agent_mock) is True


def testNmapAgent_whenCachedIpHasNoOpenPorts_skipsServiceScan(
    nmap_test_agent: nmap_agent.NmapAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    domain_msg: message.Message,
    mocker: plugin.MockerFixture,
) -> None:
    """An IP cached with no open ports (down or timed out) is not scanned again for any domain."""
    mocker.patch(
        "socket.getaddrinfo",
        return_value=[
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("35.219.200.16", 0)),
        ],
    )
    nmap_test_agent.hash_add(domain_scan.OPEN_PORTS_CACHE_KEY, {"35.219.200.16": ""})
    discover_mock = mocker.patch("agent.nmap_wrapper.NmapWrapper.discover_open_ports")
    scan_domain_mock = mocker.patch("agent.nmap_wrapper.NmapWrapper.scan_domain")

    nmap_test_agent.process(domain_msg)

    assert discover_mock.call_count == 0
    assert scan_domain_mock.call_count == 0
    assert len(agent_mock) == 0


def testNmapAgent_whenDiscoveryOutputCannotBeParsed_doesNotCacheIpAndSkipsDomain(
    nmap_test_agent: nmap_agent.NmapAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    domain_msg: message.Message,
    mocker: plugin.MockerFixture,
) -> None:
    """A failed discovery is not cached as "no open ports", so other domains on the IP retry it."""
    mocker.patch(
        "socket.getaddrinfo",
        return_value=[
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("35.219.200.16", 0)),
        ],
    )
    mocker.patch(
        "agent.nmap_wrapper.NmapWrapper.discover_open_ports",
        side_effect=nmap_wrapper.OutputParsingError("truncated xml"),
    )
    scan_domain_mock = mocker.patch("agent.nmap_wrapper.NmapWrapper.scan_domain")

    nmap_test_agent.process(domain_msg)

    assert (
        nmap_test_agent.hash_get(domain_scan.OPEN_PORTS_CACHE_KEY, "35.219.200.16")
        is None
    )
    assert scan_domain_mock.call_count == 0
    assert len(agent_mock) == 0


def testNmapAgent_whenDomainResolvesToSeveralIps_discoversAndScansEachIp(
    nmap_test_agent: nmap_agent.NmapAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    domain_msg: message.Message,
    mocker: plugin.MockerFixture,
    fake_output: None | dict[str, str],
    tmp_path: pathlib.Path,
) -> None:
    """Every IP of a round-robin domain is scanned, in the same order whatever the resolver order."""
    mocker.patch.object(domain_scan, "HOSTS_FILE_PATH", str(tmp_path / "hosts"))
    mocker.patch(
        "socket.getaddrinfo",
        return_value=[
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.20", 0)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.3", 0)),
        ],
    )
    discover_mock = mocker.patch(
        "agent.nmap_wrapper.NmapWrapper.discover_open_ports", return_value=["22"]
    )
    scan_domain_mock = mocker.patch(
        "agent.nmap_wrapper.NmapWrapper.scan_domain",
        return_value=(fake_output, HUMAN_OUTPUT),
    )
    add_hosts_entry_spy = mocker.spy(domain_scan, "add_hosts_entry")

    nmap_test_agent.process(domain_msg)

    assert [c.kwargs["host"] for c in discover_mock.call_args_list] == [
        "10.0.0.3",
        "10.0.0.20",
    ]
    assert [c.kwargs["ip"] for c in add_hosts_entry_spy.call_args_list] == [
        "10.0.0.3",
        "10.0.0.20",
    ]
    assert scan_domain_mock.call_count == 2
    assert (
        nmap_test_agent.hash_get(domain_scan.OPEN_PORTS_CACHE_KEY, "10.0.0.20") == b"22"
    )


def testGetOpenPorts_whenScanHasOpenPorts_returnsSortedPortNumbers(
    fake_output: dict[str, Any],
) -> None:
    open_ports = result_parser.get_open_ports(fake_output)

    assert open_ports == ["80", "9929", "31337"]


def testGetOpenPorts_whenHostTimedOut_returnsEmptyList() -> None:
    scan_results = {
        "nmaprun": {
            "host": {
                "@timedout": "true",
                "status": {"@state": "up"},
                "address": {"@addr": "35.219.200.16", "@addrtype": "ipv4"},
            }
        }
    }

    open_ports = result_parser.get_open_ports(scan_results)

    assert open_ports == []


def testNmapAgent_whenDomainHasOnlyIpv6_discoversPortsOnIpv6AndScansDomainWithIpv6(
    nmap_test_agent: nmap_agent.NmapAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    domain_msg: message.Message,
    mocker: plugin.MockerFixture,
    fake_output: None | dict[str, str],
    tmp_path: pathlib.Path,
) -> None:
    """A domain without an IPv4 address gets its IPv6 addresses discovered and cached, and the
    domain service scan is run over IPv6 so it hits the same addresses."""
    mocker.patch.object(domain_scan, "HOSTS_FILE_PATH", str(tmp_path / "hosts"))
    getaddrinfo_mock = mocker.patch(
        "socket.getaddrinfo",
        side_effect=[
            socket.gaierror(),
            [
                (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2001:db8::20", 0, 0, 0)),
                (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2001:db8::3", 0, 0, 0)),
            ],
        ],
    )
    discover_mock = mocker.patch(
        "agent.nmap_wrapper.NmapWrapper.discover_open_ports", return_value=["443"]
    )
    scan_domain_mock = mocker.patch(
        "agent.nmap_wrapper.NmapWrapper.scan_domain",
        return_value=(fake_output, HUMAN_OUTPUT),
    )

    nmap_test_agent.process(domain_msg)

    assert [c.kwargs["family"] for c in getaddrinfo_mock.call_args_list] == [
        socket.AF_INET,
        socket.AF_INET6,
    ]
    assert [c.kwargs["host"] for c in discover_mock.call_args_list] == [
        "2001:db8::3",
        "2001:db8::20",
    ]
    assert all(c.kwargs["is_ipv6"] is True for c in scan_domain_mock.call_args_list)
    assert (
        nmap_test_agent.hash_get(domain_scan.OPEN_PORTS_CACHE_KEY, "2001:db8::3")
        == b"443"
    )


def testNmapAgent_whenDomainHasIpv4AndIpv6_scansIpv4ThenIpv6(
    nmap_test_agent: nmap_agent.NmapAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    domain_msg: message.Message,
    mocker: plugin.MockerFixture,
    fake_output: None | dict[str, str],
    tmp_path: pathlib.Path,
) -> None:
    """Both IP versions are scanned, the IPv6 address over IPv6 so it hits the same address."""
    mocker.patch.object(domain_scan, "HOSTS_FILE_PATH", str(tmp_path / "hosts"))
    getaddrinfo_mock = mocker.patch(
        "socket.getaddrinfo",
        side_effect=[
            [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.3", 0))],
            [(socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2001:db8::3", 0, 0, 0))],
        ],
    )
    discover_mock = mocker.patch(
        "agent.nmap_wrapper.NmapWrapper.discover_open_ports", return_value=["443"]
    )
    scan_domain_mock = mocker.patch(
        "agent.nmap_wrapper.NmapWrapper.scan_domain",
        return_value=(fake_output, HUMAN_OUTPUT),
    )

    nmap_test_agent.process(domain_msg)

    assert [c.kwargs["family"] for c in getaddrinfo_mock.call_args_list] == [
        socket.AF_INET,
        socket.AF_INET6,
    ]
    assert [c.kwargs["host"] for c in discover_mock.call_args_list] == [
        "10.0.0.3",
        "2001:db8::3",
    ]
    assert [c.kwargs["is_ipv6"] for c in scan_domain_mock.call_args_list] == [
        False,
        True,
    ]


def testNmapAgent_whenNoRouteToIpv6OfDomain_keepsIpv4ResultsAndDoesNotCacheIpv6(
    nmap_test_agent: nmap_agent.NmapAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    domain_msg: message.Message,
    mocker: plugin.MockerFixture,
    fake_output: None | dict[str, str],
    tmp_path: pathlib.Path,
) -> None:
    mocker.patch.object(domain_scan, "HOSTS_FILE_PATH", str(tmp_path / "hosts"))
    mocker.patch(
        "socket.getaddrinfo",
        side_effect=[
            [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.3", 0))],
            [(socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2001:db8::3", 0, 0, 0))],
        ],
    )
    mocker.patch(
        "agent.nmap_wrapper.NmapWrapper.discover_open_ports",
        side_effect=[["443"], nmap_wrapper.NoRouteError("no route")],
    )
    scan_domain_mock = mocker.patch(
        "agent.nmap_wrapper.NmapWrapper.scan_domain",
        return_value=(fake_output, HUMAN_OUTPUT),
    )

    nmap_test_agent.process(domain_msg)

    assert scan_domain_mock.call_count == 1
    assert len(agent_mock) > 0
    ports = nmap_test_agent.hash_get(domain_scan.OPEN_PORTS_CACHE_KEY, "10.0.0.3")
    assert ports == b"443"
    assert (
        nmap_test_agent.hash_get(domain_scan.OPEN_PORTS_CACHE_KEY, "2001:db8::3")
        is None
    )


def testNmapAgent_whenNoRouteToIpv6Host_logsErrorAndEmitsNothing(
    nmap_test_agent: nmap_agent.NmapAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
    caplog: pytest.LogCaptureFixture,
) -> None:
    mocker.patch("subprocess.run")
    mocker.patch(
        "agent.nmap_wrapper.parse_output",
        return_value={"nmaprun": {"runstats": {"hosts": {"@total": "0"}}}},
    )
    mocker.patch("builtins.open", mocker.mock_open(read_data=""))

    nmap_test_agent.process(
        message.Message.from_data(
            selector="v3.asset.ip.v6",
            data={"version": 6, "host": "2001:db8::3", "mask": "128"},
        )
    )

    assert "could not scan host 2001:db8::3: nmap has no route" in caplog.text
    assert len(agent_mock) == 0


def testNmapAgent_whenScanningDomain_removesPinFromHostsFileAfterScan(
    nmap_test_agent: nmap_agent.NmapAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    domain_msg: message.Message,
    mocker: plugin.MockerFixture,
    fake_output: None | dict[str, str],
    tmp_path: pathlib.Path,
) -> None:
    """The pin is removed from /etc/hosts once the domain scan is done, and the existing entries
    are kept."""
    hosts_file = tmp_path / "hosts"
    hosts_file.write_text("127.0.0.1 localhost\n10.9.9.9 other.co\n")
    mocker.patch.object(domain_scan, "HOSTS_FILE_PATH", str(hosts_file))
    mocker.patch(
        "socket.getaddrinfo",
        return_value=[
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.20", 0)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.3", 0)),
        ],
    )
    mocker.patch(
        "agent.nmap_wrapper.NmapWrapper.discover_open_ports", return_value=["443"]
    )
    scan_domain_mock = mocker.patch(
        "agent.nmap_wrapper.NmapWrapper.scan_domain",
        return_value=(fake_output, HUMAN_OUTPUT),
    )

    nmap_test_agent.process(domain_msg)

    assert scan_domain_mock.call_args.kwargs["domain_name"] == "ostorlab.co"
    assert hosts_file.read_text() == "127.0.0.1 localhost\n10.9.9.9 other.co\n"


def testNmapAgent_whenHostsFileNotWritable_stillScansDomain(
    nmap_test_agent: nmap_agent.NmapAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    domain_msg: message.Message,
    mocker: plugin.MockerFixture,
    fake_output: None | dict[str, str],
    tmp_path: pathlib.Path,
) -> None:
    mocker.patch.object(
        domain_scan, "HOSTS_FILE_PATH", str(tmp_path / "missing_dir" / "hosts")
    )
    mocker.patch(
        "socket.getaddrinfo",
        return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.3", 0))],
    )
    mocker.patch(
        "agent.nmap_wrapper.NmapWrapper.discover_open_ports", return_value=["443"]
    )
    scan_domain_mock = mocker.patch(
        "agent.nmap_wrapper.NmapWrapper.scan_domain",
        return_value=(fake_output, HUMAN_OUTPUT),
    )

    nmap_test_agent.process(domain_msg)

    assert scan_domain_mock.call_count == 1
    assert any(m.selector == "v3.asset.domain_name.service" for m in agent_mock) is True


def testNmapAgent_whenDomainDoesNotResolve_skipsDomain(
    nmap_test_agent: nmap_agent.NmapAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    domain_msg: message.Message,
    mocker: plugin.MockerFixture,
) -> None:
    getaddrinfo_mock = mocker.patch("socket.getaddrinfo", side_effect=socket.gaierror)
    discover_mock = mocker.patch("agent.nmap_wrapper.NmapWrapper.discover_open_ports")
    scan_domain_mock = mocker.patch("agent.nmap_wrapper.NmapWrapper.scan_domain")

    nmap_test_agent.process(domain_msg)

    assert [c.kwargs["family"] for c in getaddrinfo_mock.call_args_list] == [
        socket.AF_INET,
        socket.AF_INET6,
    ]
    assert discover_mock.call_count == 0
    assert scan_domain_mock.call_count == 0
    assert len(agent_mock) == 0


def testNmapAgent_whenDomainScanFails_removesPinToCachedIpFromHostsFile(
    nmap_test_agent: nmap_agent.NmapAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    domain_msg: message.Message,
    mocker: plugin.MockerFixture,
    tmp_path: pathlib.Path,
) -> None:
    """The pin to each cached IP is written before nmap runs, and removed even when the scan fails."""
    hosts_file = tmp_path / "hosts"
    hosts_file.write_text("127.0.0.1 localhost")
    mocker.patch.object(domain_scan, "HOSTS_FILE_PATH", str(hosts_file))
    mocker.patch(
        "socket.getaddrinfo",
        return_value=[
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.20", 0)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.3", 0)),
        ],
    )
    mocker.patch(
        "agent.nmap_wrapper.NmapWrapper.discover_open_ports", return_value=["443"]
    )
    mocker.patch(
        "agent.nmap_wrapper.NmapWrapper.scan_domain",
        side_effect=subprocess.CalledProcessError(1, "nmap"),
    )
    add_hosts_entry_spy = mocker.spy(domain_scan, "add_hosts_entry")

    nmap_test_agent.process(domain_msg)

    assert [c.kwargs for c in add_hosts_entry_spy.call_args_list] == [
        {"ip": "10.0.0.3", "domain_name": "ostorlab.co"},
        {"ip": "10.0.0.20", "domain_name": "ostorlab.co"},
    ]
    assert hosts_file.read_text() == "127.0.0.1 localhost\n"
    assert len(agent_mock) == 0


def testAgentScanDomain_whenNameResolvesToSeveralAddresses_emitsTheServicesOfEachAddress(
    nmap_test_agent: nmap_agent.NmapAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    domain_msg: message.Message,
    scan_of_each_domain_address: mock.MagicMock,
) -> None:
    """Ensure every address of the domain name gets its port services."""
    nmap_test_agent.process(domain_msg)

    port_services = sorted(
        (m.selector, m.data["host"], m.data["port"], m.data["service"])
        for m in agent_mock
        if m.selector.endswith(".port.service")
    )
    assert port_services == [
        ("v3.asset.ip.v4.port.service", "192.0.2.10", 80, "http"),
        ("v3.asset.ip.v4.port.service", "192.0.2.10", 443, "https"),
        ("v3.asset.ip.v4.port.service", "192.0.2.11", 80, "http"),
        ("v3.asset.ip.v4.port.service", "192.0.2.11", 443, "https"),
        ("v3.asset.ip.v6.port.service", "2001:db8::10", 80, "http"),
        ("v3.asset.ip.v6.port.service", "2001:db8::10", 443, "https"),
    ]
    assert [
        c.kwargs["is_ipv6"] for c in scan_of_each_domain_address.call_args_list
    ] == [
        False,
        False,
        True,
    ]


def testAgentScanDomain_whenNameResolvesToSeveralAddresses_emitsEachDomainServiceOnce(
    nmap_test_agent: nmap_agent.NmapAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    domain_msg: message.Message,
    scan_of_each_domain_address: mock.MagicMock,
) -> None:
    """Ensure the services the addresses share are reported once for the domain name."""
    nmap_test_agent.process(domain_msg)

    domain_services = [
        (m.data["port"], m.data["schema"])
        for m in agent_mock
        if m.selector == "v3.asset.domain_name.service"
    ]
    assert domain_services == [(80, "http"), (443, "https")]
    domain_fingerprints = [
        (m.data["port"], m.data["schema"], m.data["library_name"])
        for m in agent_mock
        if m.selector == "v3.fingerprint.domain_name.service.library"
    ]
    assert domain_fingerprints == [(80, "http", "nginx"), (443, "https", "nginx")]


def testAgentScanDomain_whenNameResolvesToSeveralAddresses_reportsOneFindingWithTheirPorts(
    nmap_test_agent: nmap_agent.NmapAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    domain_msg: message.Message,
    scan_of_each_domain_address: mock.MagicMock,
) -> None:
    """Ensure the domain name gets one network scan finding holding the ports of all its addresses."""
    nmap_test_agent.process(domain_msg)

    findings = [m for m in agent_mock if m.selector == "v3.report.vulnerability"]
    assert len(findings) == 1
    location = findings[0].data["vulnerability_location"]
    assert location["domain_name"]["name"] == "ostorlab.co"
    assert [metadata["value"] for metadata in location["metadata"]] == ["80", "443"]


def testAgentScanDomain_whenScanOfOneAddressFails_emitsTheServicesOfTheOtherAddresses(
    nmap_test_agent: nmap_agent.NmapAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    domain_msg: message.Message,
    scan_of_each_domain_address: mock.MagicMock,
    fake_output_domain_addresses: dict[str, Any],
) -> None:
    """Ensure a failed scan of one address keeps the results of the other addresses."""
    hosts = fake_output_domain_addresses["nmaprun"]["host"]
    scan_of_each_domain_address.side_effect = [
        subprocess.CalledProcessError(1, "nmap"),
        ({"nmaprun": {"host": hosts[1]}}, HUMAN_OUTPUT),
        ({"nmaprun": {"host": hosts[2]}}, HUMAN_OUTPUT),
    ]

    nmap_test_agent.process(domain_msg)

    scanned_hosts = {
        m.data["host"] for m in agent_mock if m.selector.endswith(".port.service")
    }
    assert scanned_hosts == {"192.0.2.11", "2001:db8::10"}


def testAgentScanDomain_whenResolverAnswersWithNat64Addresses_leavesThemOut(
    nmap_test_agent: nmap_agent.NmapAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    domain_msg: message.Message,
    mocker: plugin.MockerFixture,
    fake_output: None | dict[str, str],
    tmp_path: pathlib.Path,
) -> None:
    """Ensure the IPv6 addresses a DNS64 resolver makes up from the IPv4 addresses are not scanned."""
    mocker.patch.object(domain_scan, "HOSTS_FILE_PATH", str(tmp_path / "hosts"))
    mocker.patch(
        "socket.getaddrinfo",
        side_effect=[
            [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.0.2.10", 0))],
            [
                (
                    socket.AF_INET6,
                    socket.SOCK_STREAM,
                    6,
                    "",
                    ("64:ff9b::c000:20a", 0, 0, 0),
                )
            ],
        ],
    )
    discover_mock = mocker.patch(
        "agent.nmap_wrapper.NmapWrapper.discover_open_ports", return_value=["443"]
    )
    scan_domain_mock = mocker.patch(
        "agent.nmap_wrapper.NmapWrapper.scan_domain",
        return_value=(fake_output, HUMAN_OUTPUT),
    )

    nmap_test_agent.process(domain_msg)

    assert [c.kwargs["host"] for c in discover_mock.call_args_list] == ["192.0.2.10"]
    assert [c.kwargs["is_ipv6"] for c in scan_domain_mock.call_args_list] == [False]


def testScanDomain_whenNoAddressHasAHostUp_returnsTheRunWithoutHosts(
    nmap_test_agent: nmap_agent.NmapAgent,
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
    no_host_domain_scan_xml: str,
    tmp_path: pathlib.Path,
) -> None:
    """Ensure scans that found no host up give nmap's run without hosts."""
    mocker.patch.object(domain_scan, "HOSTS_FILE_PATH", str(tmp_path / "hosts"))
    mocker.patch(
        "socket.getaddrinfo",
        return_value=[
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.0.2.10", 0)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.0.2.11", 0)),
        ],
    )
    mocker.patch(
        "agent.nmap_wrapper.NmapWrapper.discover_open_ports", return_value=["443"]
    )
    mocker.patch(
        "agent.nmap_wrapper.NmapWrapper.scan_domain",
        return_value=(nmap_wrapper.parse_output(no_host_domain_scan_xml), ""),
    )

    results = domain_scan.scan_domain(
        domain_name="example.com",
        options=nmap_options.NmapOptions(scripts=None),
        persist=nmap_test_agent,
    )

    assert results is not None
    scan_results, _ = results
    assert scan_results["nmaprun"]["@scanner"] == "nmap"
    assert scan_results["nmaprun"].get("host") is None


def testGetHostServices_whenHttpRunsInsideTls_returnsHttps(
    fake_output_product: dict[str, Any],
) -> None:
    """Ensure a TLS port nmap identifies as http is reported as https."""
    host = fake_output_product["nmaprun"]["host"]

    services = {
        service["port"]: service["service"]
        for service in generators.get_host_services(host)
    }

    assert services[443] == "https"
    assert services[80] == "http-proxy"


SHARED_IP = "35.219.200.16"
PLAIN_PORTS_XML = (
    '<port protocol="tcp" portid="22"><state state="open"/>'
    '<service name="ssh" product="OpenSSH" version="8.9"/>'
    '<script id="banner" output="SSH-2.0-OpenSSH_8.9"/></port>'
    '<port protocol="tcp" portid="80"><state state="open"/>'
    '<service name="http" product="Pepyaka"/></port>'
)
UNIDENTIFIED_PORT_XML = (
    '<port protocol="tcp" portid="8443"><state state="open"/></port>'
)
TLS_PORT_XML = (
    '<port protocol="tcp" portid="443"><state state="open"/>'
    '<service name="http" product="Pepyaka" tunnel="ssl"/></port>'
)


def _service_scan_output(
    domain_name: str, ports_xml: str
) -> tuple[dict[str, Any], str]:
    """Nmap XML and normal output of a service scan of a domain pinned to the shared IP."""
    command = f"nmap -sV -n -p 22,80 -T3 -sS -Pn --script banner {domain_name}"
    xml = (
        f'<nmaprun scanner="nmap" args="{command}" version="7.94">'
        f'<host><status state="up"/><address addr="{SHARED_IP}" addrtype="ipv4"/>'
        f'<hostnames><hostname name="{domain_name}" type="user"/></hostnames>'
        f"<ports>{ports_xml}</ports></host></nmaprun>"
    )
    normal = (
        f"# Nmap 7.94 scan initiated Wed Dec  2 15:52:00 2026 as: {command}\n"
        f"Nmap scan report for {domain_name} ({SHARED_IP})\n"
        "PORT   STATE SERVICE VERSION\n"
        "22/tcp open  ssh     OpenSSH 8.9\n"
        "|_banner: SSH-2.0-OpenSSH_8.9\n"
    )
    return xmltodict.parse(xml), normal


def _process_domains_on_shared_ip(
    agent: nmap_agent.NmapAgent,
    mocker: plugin.MockerFixture,
    tmp_path: pathlib.Path,
    domain_names: list[str],
    ports_xml: str,
) -> mock.MagicMock:
    """Process domains resolving to the shared IP; returns the mock of the nmap service scan."""
    mocker.patch.object(domain_scan, "HOSTS_FILE_PATH", str(tmp_path / "hosts"))
    mocker.patch(
        "socket.getaddrinfo",
        return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", (SHARED_IP, 0))],
    )
    mocker.patch(
        "agent.nmap_wrapper.NmapWrapper.discover_open_ports",
        return_value=["22", "80"],
    )
    scan_domain_mock: mock.MagicMock = mocker.patch(
        "agent.nmap_wrapper.NmapWrapper.scan_domain",
        side_effect=lambda domain_name, is_ipv6: _service_scan_output(
            domain_name, ports_xml
        ),
    )
    for domain_name in domain_names:
        agent.process(
            message.Message.from_data(
                selector="v3.asset.domain_name", data={"name": domain_name}
            )
        )
    return scan_domain_mock


def _messages_as_json(messages: list[message.Message]) -> list[str]:
    """Selector and data of each message, serialized for comparison."""
    return [
        json.dumps({"selector": m.selector, "data": m.data}, sort_keys=True)
        for m in messages
    ]


@pytest.mark.parametrize(
    "nmap_agent_banner_script",
    [{"reuse_service_scan_across_domains": True}],
    indirect=True,
)
def testNmapAgent_whenSecondDomainOnScannedIp_reusesServiceScanAndEmitsSameMessages(
    nmap_agent_banner_script: nmap_agent.NmapAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
    tmp_path: pathlib.Path,
) -> None:
    """The second domain on an IP gets the messages a fresh service scan for it would give."""
    add_spy = mocker.spy(nmap_agent_banner_script, "add")

    scan_domain_mock = _process_domains_on_shared_ip(
        nmap_agent_banner_script,
        mocker,
        tmp_path,
        ["a.hosted.app"],
        PLAIN_PORTS_XML,
    )
    first_messages = list(agent_mock)
    agent_mock.clear()
    nmap_agent_banner_script.process(
        message.Message.from_data(
            selector="v3.asset.domain_name", data={"name": "b.hosted.app"}
        )
    )

    assert [c.kwargs["domain_name"] for c in scan_domain_mock.call_args_list] == [
        "a.hosted.app"
    ]
    assert add_spy.call_args.kwargs["key"] == (
        f"{domain_scan.SERVICE_SCAN_CACHE_KEY_PREFIX}:{SHARED_IP}:22,80"
    )
    assert _messages_as_json(agent_mock) == [
        m.replace("a.hosted.app", "b.hosted.app")
        for m in _messages_as_json(first_messages)
    ]
    selectors = {m.selector for m in agent_mock}
    assert "v3.fingerprint.domain_name.service.library" in selectors
    assert "v3.asset.domain_name.service" in selectors
    assert "v3.asset.ip.v4.port.service" in selectors
    assert "v3.fingerprint.ip.v4.service.library" in selectors
    assert "v3.report.vulnerability" in selectors
    domain_fingerprints = [
        m.data
        for m in agent_mock
        if m.selector == "v3.fingerprint.domain_name.service.library"
    ]
    assert all(f["name"] == "b.hosted.app" for f in domain_fingerprints) is True


def testNmapAgent_whenFirstDomainOnIp_runsServiceScanAndEmitsItsResult(
    nmap_agent_banner_script: nmap_agent.NmapAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
    tmp_path: pathlib.Path,
) -> None:
    """The first domain on an IP runs the service scan on the open ports as before."""
    scan_domain_mock = _process_domains_on_shared_ip(
        nmap_agent_banner_script,
        mocker,
        tmp_path,
        ["a.hosted.app"],
        PLAIN_PORTS_XML,
    )

    assert scan_domain_mock.call_count == 1
    assert scan_domain_mock.call_args.kwargs == {
        "domain_name": "a.hosted.app",
        "is_ipv6": False,
    }
    assert {
        (m.data["port"], m.data["library_name"])
        for m in agent_mock
        if m.selector == "v3.fingerprint.domain_name.service.library"
    } == {(22, "OpenSSH"), (22, "SSH-2.0-OpenSSH_8.9"), (80, "Pepyaka")}


@pytest.mark.parametrize(
    "nmap_agent_banner_script",
    [{"reuse_service_scan_across_domains": True}],
    indirect=True,
)
def testNmapAgent_whenOpenPortsOfIpChange_runsServiceScanAgain(
    nmap_agent_banner_script: nmap_agent.NmapAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
    tmp_path: pathlib.Path,
) -> None:
    """A cached service scan is reused only for the same set of open ports."""
    scan_domain_mock = _process_domains_on_shared_ip(
        nmap_agent_banner_script,
        mocker,
        tmp_path,
        ["a.hosted.app"],
        PLAIN_PORTS_XML,
    )
    nmap_agent_banner_script.hash_add(
        domain_scan.OPEN_PORTS_CACHE_KEY, {SHARED_IP: "22,80,8080"}
    )
    wrapper_init_spy = mocker.spy(nmap_wrapper.NmapWrapper, "__init__")

    nmap_agent_banner_script.process(
        message.Message.from_data(
            selector="v3.asset.domain_name", data={"name": "b.hosted.app"}
        )
    )

    assert [c.kwargs["domain_name"] for c in scan_domain_mock.call_args_list] == [
        "a.hosted.app",
        "b.hosted.app",
    ]
    assert wrapper_init_spy.call_args.kwargs["options"].ports == "22,80,8080"


@pytest.mark.parametrize(
    "nmap_agent_banner_script",
    [{"reuse_service_scan_across_domains": True}],
    indirect=True,
)
def testNmapAgent_whenCachedServiceScanExpired_runsServiceScanAgain(
    nmap_agent_banner_script: nmap_agent.NmapAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
    tmp_path: pathlib.Path,
) -> None:
    """The service scan is stored with the 7 days expiry of add; once gone, the IP is scanned again."""
    add_spy = mocker.spy(nmap_agent_banner_script, "add")
    scan_domain_mock = _process_domains_on_shared_ip(
        nmap_agent_banner_script,
        mocker,
        tmp_path,
        ["a.hosted.app"],
        PLAIN_PORTS_XML,
    )
    cache_key = f"{domain_scan.SERVICE_SCAN_CACHE_KEY_PREFIX}:{SHARED_IP}:22,80"
    assert add_spy.call_count == 1
    assert cache_key in agent_persist_mock
    del agent_persist_mock[cache_key]

    nmap_agent_banner_script.process(
        message.Message.from_data(
            selector="v3.asset.domain_name", data={"name": "b.hosted.app"}
        )
    )

    assert [c.kwargs["domain_name"] for c in scan_domain_mock.call_args_list] == [
        "a.hosted.app",
        "b.hosted.app",
    ]


@pytest.mark.parametrize(
    "nmap_agent_banner_script",
    [{"reuse_service_scan_across_domains": True}],
    indirect=True,
)
def testNmapAgent_whenIpHasTlsPort_runsServiceScanForEachDomain(
    nmap_agent_banner_script: nmap_agent.NmapAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
    tmp_path: pathlib.Path,
) -> None:
    """TLS ports are probed with the domain as SNI, so their service scan is not reused by default."""
    scan_domain_mock = _process_domains_on_shared_ip(
        nmap_agent_banner_script,
        mocker,
        tmp_path,
        ["a.hosted.app", "b.hosted.app"],
        PLAIN_PORTS_XML + TLS_PORT_XML,
    )

    assert scan_domain_mock.call_count == 2
    assert (
        any(
            str(key).startswith(domain_scan.SERVICE_SCAN_CACHE_KEY_PREFIX)
            for key in agent_persist_mock
        )
        is False
    )


@pytest.mark.parametrize(
    "nmap_agent_banner_script",
    [
        {
            "reuse_service_scan_across_domains": True,
            "reuse_tls_service_scan_across_domains": True,
        }
    ],
    indirect=True,
)
def testNmapAgent_whenReuseTlsServiceScanAcrossDomains_reusesServiceScanOfTlsPorts(
    nmap_agent_banner_script: nmap_agent.NmapAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
    tmp_path: pathlib.Path,
) -> None:
    """With both reuse arguments, an IP with TLS ports is scanned once."""
    scan_domain_mock = _process_domains_on_shared_ip(
        nmap_agent_banner_script,
        mocker,
        tmp_path,
        ["a.hosted.app", "b.hosted.app"],
        PLAIN_PORTS_XML + TLS_PORT_XML,
    )

    assert scan_domain_mock.call_count == 1
    assert {
        (m.data["name"], m.data["port"], m.data["schema"])
        for m in agent_mock
        if m.selector == "v3.asset.domain_name.service"
    } == {
        (name, port, schema)
        for name in ("a.hosted.app", "b.hosted.app")
        for port, schema in ((22, "ssh"), (80, "http"), (443, "https"))
    }


@pytest.mark.parametrize(
    "nmap_agent_banner_script",
    [{"reuse_service_scan_across_domains": True, "script_default": True}],
    indirect=True,
)
def testNmapAgent_whenDefaultScriptsRun_runsServiceScanForEachDomain(
    nmap_agent_banner_script: nmap_agent.NmapAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
    tmp_path: pathlib.Path,
) -> None:
    """Default scripts send the domain name, e.g. as HTTP Host header, so their scan is not reused."""
    scan_domain_mock = _process_domains_on_shared_ip(
        nmap_agent_banner_script,
        mocker,
        tmp_path,
        ["a.hosted.app", "b.hosted.app"],
        PLAIN_PORTS_XML,
    )

    assert scan_domain_mock.call_count == 2


def testNmapAgent_whenReuseServiceScanAcrossDomainsUnset_runsServiceScanForEachDomainWithoutCache(
    nmap_agent_banner_script: nmap_agent.NmapAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
    tmp_path: pathlib.Path,
) -> None:
    """By default the service scan runs for every domain and nothing is read from or written to its cache."""
    add_spy = mocker.spy(nmap_agent_banner_script, "add")
    get_spy = mocker.spy(nmap_agent_banner_script, "get")

    scan_domain_mock = _process_domains_on_shared_ip(
        nmap_agent_banner_script,
        mocker,
        tmp_path,
        ["a.hosted.app", "b.hosted.app"],
        PLAIN_PORTS_XML,
    )

    assert [c.kwargs["domain_name"] for c in scan_domain_mock.call_args_list] == [
        "a.hosted.app",
        "b.hosted.app",
    ]
    assert add_spy.call_count == 0
    assert get_spy.call_count == 0
    assert (
        any(
            str(key).startswith(domain_scan.SERVICE_SCAN_CACHE_KEY_PREFIX)
            for key in agent_persist_mock
        )
        is False
    )


@pytest.mark.parametrize(
    "nmap_agent_banner_script",
    [{"reuse_service_scan_across_domains": True}],
    indirect=True,
)
def testNmapAgent_whenIpHasUnidentifiedService_runsServiceScanForEachDomain(
    nmap_agent_banner_script: nmap_agent.NmapAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
    tmp_path: pathlib.Path,
) -> None:
    """A port with no identified service may be TLS, so its service scan is not reused by default."""
    scan_domain_mock = _process_domains_on_shared_ip(
        nmap_agent_banner_script,
        mocker,
        tmp_path,
        ["a.hosted.app", "b.hosted.app"],
        PLAIN_PORTS_XML + UNIDENTIFIED_PORT_XML,
    )

    assert scan_domain_mock.call_count == 2


@pytest.mark.parametrize(
    "nmap_agent_banner_script",
    [{"reuse_service_scan_across_domains": True}],
    indirect=True,
)
def testNmapAgent_whenCachedServiceScanIncomplete_runsServiceScanAgain(
    nmap_agent_banner_script: nmap_agent.NmapAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
    tmp_path: pathlib.Path,
) -> None:
    """A cached entry missing a field is ignored and the IP is scanned again."""
    cache_key = f"{domain_scan.SERVICE_SCAN_CACHE_KEY_PREFIX}:{SHARED_IP}:22,80"
    agent_persist_mock[cache_key] = json.dumps({"domain_name": "a.hosted.app"})

    scan_domain_mock = _process_domains_on_shared_ip(
        nmap_agent_banner_script,
        mocker,
        tmp_path,
        ["b.hosted.app"],
        PLAIN_PORTS_XML,
    )

    assert [c.kwargs["domain_name"] for c in scan_domain_mock.call_args_list] == [
        "b.hosted.app"
    ]


WEB_PORTS_BY_NUMBER_XML = (
    '<port protocol="tcp" portid="80"><state state="open"/>'
    '<service name="http" method="table" conf="3"/></port>'
    '<port protocol="tcp" portid="443"><state state="open"/>'
    '<service name="https" method="table" conf="3"/></port>'
)
ALL_WEB_PORTS_BY_NUMBER_XML = (
    f"{WEB_PORTS_BY_NUMBER_XML}"
    '<port protocol="tcp" portid="8080"><state state="open"/>'
    '<service name="http-proxy" method="table" conf="3"/></port>'
    '<port protocol="tcp" portid="8443"><state state="open"/>'
    '<service name="https-alt" method="table" conf="3"/></port>'
)
SSH_PORT_XML = (
    '<port protocol="tcp" portid="22"><state state="open"/>'
    '<service name="ssh" product="OpenSSH" version="8.9"/>'
    '<script id="banner" output="SSH-2.0-OpenSSH_8.9"/></port>'
)


def _process_domain_with_open_ports(
    agent: nmap_agent.NmapAgent,
    mocker: plugin.MockerFixture,
    tmp_path: pathlib.Path,
    open_ports: list[str],
    scans_ports_xml: list[str],
) -> list[nmap_options.NmapOptions]:
    """Process a domain on the shared IP with the open ports; the scans answer with the ports XML in turn.

    Returns the options of the service scans.
    """
    mocker.patch.object(domain_scan, "HOSTS_FILE_PATH", str(tmp_path / "hosts"))
    mocker.patch(
        "socket.getaddrinfo",
        return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", (SHARED_IP, 0))],
    )
    mocker.patch(
        "agent.nmap_wrapper.NmapWrapper.discover_open_ports", return_value=open_ports
    )
    mocker.patch(
        "agent.nmap_wrapper.NmapWrapper.scan_domain",
        side_effect=[
            _service_scan_output("a.hosted.app", ports_xml)
            for ports_xml in scans_ports_xml
        ],
    )
    wrapper_init_spy = mocker.spy(nmap_wrapper.NmapWrapper, "__init__")

    agent.process(
        message.Message.from_data(
            selector="v3.asset.domain_name", data={"name": "a.hosted.app"}
        )
    )

    return [c.kwargs["options"] for c in wrapper_init_spy.call_args_list[1:]]


@pytest.mark.parametrize(
    "nmap_agent_banner_script",
    [{"identify_web_port_services": False}],
    indirect=True,
)
def testNmapAgent_whenWebPortServicesNotIdentified_scansWebPortsWithoutVersionDetectionOrScripts(
    nmap_agent_banner_script: nmap_agent.NmapAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
    tmp_path: pathlib.Path,
) -> None:
    """The web ports get a ports-only scan and the other ports the full service scan."""
    scans_options = _process_domain_with_open_ports(
        nmap_agent_banner_script,
        mocker,
        tmp_path,
        ["22", "80", "443"],
        [WEB_PORTS_BY_NUMBER_XML, SSH_PORT_XML],
    )

    assert [o.ports for o in scans_options] == ["80,443", "22"]
    web_options, other_options = scans_options
    assert web_options.version_detection is False
    assert web_options.scripts is None
    assert web_options.script_default is False
    assert web_options.os_detection is False
    assert other_options.version_detection is True
    assert other_options.scripts == ["banner"]


@pytest.mark.parametrize(
    "nmap_agent_banner_script",
    [{"identify_web_port_services": False}],
    indirect=True,
)
def testNmapAgent_whenWebPortServicesNotIdentified_emitsWebPortsAsHttpOrHttps(
    nmap_agent_banner_script: nmap_agent.NmapAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
    tmp_path: pathlib.Path,
) -> None:
    """The web ports are still emitted as open http or https services, without a product."""
    _process_domain_with_open_ports(
        nmap_agent_banner_script,
        mocker,
        tmp_path,
        ["22", "80", "443", "8080", "8443"],
        [ALL_WEB_PORTS_BY_NUMBER_XML, SSH_PORT_XML],
    )

    assert {
        (m.data["port"], m.data["service"])
        for m in agent_mock
        if m.selector == "v3.asset.ip.v4.port.service"
    } == {(22, "ssh"), (80, "http"), (443, "https"), (8080, "http"), (8443, "https")}
    assert {
        (m.data["port"], m.data["schema"])
        for m in agent_mock
        if m.selector == "v3.asset.domain_name.service"
    } == {(22, "ssh"), (80, "http"), (443, "https"), (8080, "http"), (8443, "https")}
    assert {
        m.data["port"]
        for m in agent_mock
        if m.selector == "v3.fingerprint.domain_name.service.library"
    } == {22}


@pytest.mark.parametrize(
    "nmap_agent_banner_script",
    [
        {
            "identify_web_port_services": False,
            "reuse_service_scan_across_domains": True,
        }
    ],
    indirect=True,
)
def testNmapAgent_whenWebPortServicesNotIdentifiedAndScanReused_emitsWebPortsAsHttpOrHttps(
    nmap_agent_banner_script: nmap_agent.NmapAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
    tmp_path: pathlib.Path,
) -> None:
    """A second domain reusing the cached scan of the IP gets the web ports as http or https too."""
    _process_domain_with_open_ports(
        nmap_agent_banner_script,
        mocker,
        tmp_path,
        ["22", "80", "443", "8080", "8443"],
        [ALL_WEB_PORTS_BY_NUMBER_XML, SSH_PORT_XML],
    )
    agent_mock.clear()

    nmap_agent_banner_script.process(
        message.Message.from_data(
            selector="v3.asset.domain_name", data={"name": "b.hosted.app"}
        )
    )

    assert {
        (m.data["name"], m.data["port"], m.data["schema"])
        for m in agent_mock
        if m.selector == "v3.asset.domain_name.service"
    } == {
        ("b.hosted.app", 22, "ssh"),
        ("b.hosted.app", 80, "http"),
        ("b.hosted.app", 443, "https"),
        ("b.hosted.app", 8080, "http"),
        ("b.hosted.app", 8443, "https"),
    }


@pytest.mark.parametrize(
    "nmap_agent_banner_script",
    [{"identify_web_port_services": False}],
    indirect=True,
)
def testNmapAgent_whenOnlyWebPortsOpenAndServicesNotIdentified_runsOnlyThePortsOnlyScan(
    nmap_agent_banner_script: nmap_agent.NmapAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
    tmp_path: pathlib.Path,
) -> None:
    """An IP with only web ports open runs no service scan."""
    scans_options = _process_domain_with_open_ports(
        nmap_agent_banner_script,
        mocker,
        tmp_path,
        ["80", "443"],
        [WEB_PORTS_BY_NUMBER_XML],
    )

    assert [(o.ports, o.version_detection) for o in scans_options] == [
        ("80,443", False)
    ]


def testNmapAgent_whenWebPortServicesIdentifiedByDefault_keepsTheServiceNamesOfTheScan(
    nmap_agent_banner_script: nmap_agent.NmapAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
    tmp_path: pathlib.Path,
) -> None:
    """By default the web ports are emitted with the service names nmap gives them."""
    _process_domain_with_open_ports(
        nmap_agent_banner_script,
        mocker,
        tmp_path,
        ["8080", "8443"],
        [ALL_WEB_PORTS_BY_NUMBER_XML],
    )

    assert {
        (m.data["port"], m.data["schema"])
        for m in agent_mock
        if m.selector == "v3.asset.domain_name.service"
    } == {(80, "http"), (443, "https"), (8080, "http-proxy"), (8443, "https-alt")}


def testNmapAgent_whenWebPortServicesIdentifiedByDefault_runsOneServiceScanOnAllOpenPorts(
    nmap_agent_banner_script: nmap_agent.NmapAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
    tmp_path: pathlib.Path,
) -> None:
    """By default the web ports keep the service scan, in one scan with the other ports."""
    scans_options = _process_domain_with_open_ports(
        nmap_agent_banner_script,
        mocker,
        tmp_path,
        ["22", "80"],
        [PLAIN_PORTS_XML],
    )

    assert [(o.ports, o.version_detection) for o in scans_options] == [("22,80", True)]


@pytest.mark.parametrize(
    "nmap_agent_banner_script",
    [{"report_network_scan_findings": False}],
    indirect=True,
)
def testNmapAgent_whenNetworkScanFindingsNotReportedOnDomain_emitsServicesWithoutVulnerability(
    nmap_agent_banner_script: nmap_agent.NmapAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
    tmp_path: pathlib.Path,
) -> None:
    """A domain scan still emits its services and fingerprints, but no Network Port Scan finding."""
    _process_domain_with_open_ports(
        nmap_agent_banner_script, mocker, tmp_path, ["22", "80"], [PLAIN_PORTS_XML]
    )

    selectors = {m.selector for m in agent_mock}
    assert "v3.asset.ip.v4.port.service" in selectors
    assert "v3.fingerprint.domain_name.service.library" in selectors
    assert "v3.report.vulnerability" not in selectors


@pytest.mark.parametrize(
    "nmap_agent_banner_script",
    [{"report_network_scan_findings": False}],
    indirect=True,
)
def testNmapAgent_whenNetworkScanFindingsNotReportedOnIp_emitsServicesWithoutVulnerability(
    nmap_agent_banner_script: nmap_agent.NmapAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    ipv4_msg: message.Message,
    mocker: plugin.MockerFixture,
) -> None:
    """An IP scan still emits its services, but no Network Port Scan finding."""
    mocker.patch(
        "agent.nmap_wrapper.NmapWrapper.scan_hosts",
        return_value=(JSON_OUTPUT, HUMAN_OUTPUT),
    )

    nmap_agent_banner_script.process(ipv4_msg)

    assert [m.selector for m in agent_mock] == ["v3.asset.ip.v4.port.service"]


@pytest.mark.parametrize(
    "nmap_agent_banner_script",
    [{"skip_banner_on_web_ports": True}],
    indirect=True,
)
def testNmapAgent_whenBannerSkippedOnWebPortsForIp_runsTheBannerScriptOnTheOtherPorts(
    nmap_agent_banner_script: nmap_agent.NmapAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    ipv4_msg: message.Message,
    mocker: plugin.MockerFixture,
) -> None:
    """The IP scan keeps the banner script, limited to every port but the web ports."""
    mocker.patch(
        "agent.nmap_wrapper.NmapWrapper.scan_hosts",
        return_value=(JSON_OUTPUT, HUMAN_OUTPUT),
    )
    wrapper_init_spy = mocker.spy(nmap_wrapper.NmapWrapper, "__init__")

    nmap_agent_banner_script.process(ipv4_msg)

    options = wrapper_init_spy.call_args.args[1]
    assert options.banner_ports == nmap_options.get_ports_except_web_ports()
    assert "banner.ports=1-79,81-442,444-8079,8081-8442,8444-65535" in (
        options.command_options
    )


@pytest.mark.parametrize(
    "nmap_agent_banner_script",
    [{"skip_banner_on_web_ports": True}],
    indirect=True,
)
def testNmapAgent_whenBannerSkippedOnWebPortsForDomain_limitsTheBannerScriptOfTheServiceScan(
    nmap_agent_banner_script: nmap_agent.NmapAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
    tmp_path: pathlib.Path,
) -> None:
    """The service scan of a domain runs the banner script on every port but the web ports."""
    scans_options = _process_domain_with_open_ports(
        nmap_agent_banner_script, mocker, tmp_path, ["22", "80"], [PLAIN_PORTS_XML]
    )

    assert [o.banner_ports for o in scans_options] == [
        nmap_options.get_ports_except_web_ports()
    ]


def testNmapAgent_whenBannerNotSkippedOnWebPortsByDefault_runsTheBannerScriptOnAllPorts(
    nmap_agent_banner_script: nmap_agent.NmapAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
    tmp_path: pathlib.Path,
) -> None:
    """By default the banner script runs on every port."""
    scans_options = _process_domain_with_open_ports(
        nmap_agent_banner_script, mocker, tmp_path, ["22", "80"], [PLAIN_PORTS_XML]
    )

    assert [o.banner_ports for o in scans_options] == [None]
    assert "--script-args" not in scans_options[0].command_options


SCANNED_IP = "127.0.0.1"
LINUX_OS_XML = (
    '<os><osmatch name="Linux 5.0 - 5.14" accuracy="100" line="1">'
    '<osclass type="general purpose" vendor="Linux" osfamily="Linux" osgen="5.X" accuracy="100"/>'
    "</osmatch></os>"
)
SSH_PORT_BY_NUMBER_XML = (
    '<port protocol="tcp" portid="22"><state state="open"/>'
    '<service name="ssh" method="table" conf="3"/></port>'
)


def _ip_scan_output(
    ports_xml: str,
    os_xml: str = "",
    ip: str = SCANNED_IP,
    addrtype: str = "ipv4",
) -> tuple[dict[str, Any], str]:
    """Nmap XML and normal output of a scan of one IP, by default the IP of the IPv4 message."""
    xml = (
        f'<nmaprun scanner="nmap" args="nmap -n {ip}" version="7.94">'
        f'<host><status state="up"/><address addr="{ip}" addrtype="{addrtype}"/>'
        f"<ports>{ports_xml}</ports>{os_xml}</host></nmaprun>"
    )
    return xmltodict.parse(xml), f"Nmap scan report for {ip}\n"


def _process_ip(
    agent: nmap_agent.NmapAgent,
    mocker: plugin.MockerFixture,
    ipv4_msg: message.Message,
    scans_output: list[tuple[dict[str, Any], str] | Exception],
) -> list[nmap_options.NmapOptions]:
    """Process the IPv4 message; the scans answer with the outputs in turn. Returns the options of the scans."""
    mocker.patch("agent.nmap_wrapper.NmapWrapper.scan_hosts", side_effect=scans_output)
    wrapper_init_spy = mocker.spy(nmap_wrapper.NmapWrapper, "__init__")

    agent.process(ipv4_msg)

    return [
        c.kwargs["options"] if "options" in c.kwargs else c.args[1]
        for c in wrapper_init_spy.call_args_list
    ]


@pytest.mark.parametrize(
    "nmap_agent_banner_script",
    [{"identify_web_port_services": False, "fast_mode": True}],
    indirect=True,
)
def testNmapAgent_whenWebPortServicesNotIdentified_scansIpInTwoSteps(
    nmap_agent_banner_script: nmap_agent.NmapAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
    ipv4_msg: message.Message,
) -> None:
    """A ports-only scan with OS detection, then a service scan of the open ports other than the web ports."""
    scans_options = _process_ip(
        nmap_agent_banner_script,
        mocker,
        ipv4_msg,
        [
            _ip_scan_output(
                SSH_PORT_BY_NUMBER_XML + WEB_PORTS_BY_NUMBER_XML, LINUX_OS_XML
            ),
            _ip_scan_output(SSH_PORT_XML),
        ],
    )

    assert len(scans_options) == 2
    discovery_options, service_options = scans_options
    assert discovery_options.fast_mode is True
    assert discovery_options.version_detection is False
    assert discovery_options.scripts is None
    assert discovery_options.os_detection is True
    assert service_options.ports == "22"
    assert service_options.no_ping is True
    assert service_options.version_detection is True
    assert service_options.scripts == ["banner"]
    assert service_options.os_detection is False


@pytest.mark.parametrize(
    "nmap_agent_banner_script",
    [{"identify_web_port_services": False}],
    indirect=True,
)
def testNmapAgent_whenWebPortServicesNotIdentified_emitsIpWebPortsAsHttpOrHttpsWithOtherServicesAndOs(
    nmap_agent_banner_script: nmap_agent.NmapAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
    ipv4_msg: message.Message,
) -> None:
    """The web ports come from the ports-only scan, the other ports from the service scan, the OS from the first."""
    _process_ip(
        nmap_agent_banner_script,
        mocker,
        ipv4_msg,
        [
            _ip_scan_output(
                SSH_PORT_BY_NUMBER_XML + ALL_WEB_PORTS_BY_NUMBER_XML, LINUX_OS_XML
            ),
            _ip_scan_output(SSH_PORT_XML),
        ],
    )

    assert {
        (m.data["port"], m.data["service"])
        for m in agent_mock
        if m.selector == "v3.asset.ip.v4.port.service"
    } == {(22, "ssh"), (80, "http"), (443, "https"), (8080, "http"), (8443, "https")}
    libraries = [
        m.data
        for m in agent_mock
        if m.selector == "v3.fingerprint.ip.v4.service.library"
    ]
    assert {
        (data.get("library_name"), data.get("library_version")) for data in libraries
    } >= {("OpenSSH", "8.9"), ("Linux", "5.X")}
    assert all(
        data.get("library_name") not in ("http-proxy", "https-alt")
        for data in libraries
    )


@pytest.mark.parametrize(
    "nmap_agent_banner_script",
    [{"identify_web_port_services": False}],
    indirect=True,
)
def testNmapAgent_whenOnlyWebPortsOpenOnIpAndServicesNotIdentified_runsOnlyThePortsOnlyScan(
    nmap_agent_banner_script: nmap_agent.NmapAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
    ipv4_msg: message.Message,
) -> None:
    """An IP with only web ports open runs no service scan."""
    scans_options = _process_ip(
        nmap_agent_banner_script,
        mocker,
        ipv4_msg,
        [_ip_scan_output(WEB_PORTS_BY_NUMBER_XML)],
    )

    assert [o.version_detection for o in scans_options] == [False]


@pytest.mark.parametrize(
    "nmap_agent_banner_script",
    [{"identify_web_port_services": False}],
    indirect=True,
)
def testNmapAgent_whenWebPortServicesNotIdentifiedOnIpRange_runsOneServiceScanPerSubnet(
    nmap_agent_banner_script: nmap_agent.NmapAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
    ipv4_msg_with_mask: message.Message,
) -> None:
    """A range keeps the single scan with version detection on every port."""
    scans_options = _process_ip(
        nmap_agent_banner_script,
        mocker,
        ipv4_msg_with_mask,
        [_ip_scan_output(SSH_PORT_XML) for _ in range(4)],
    )

    assert len(scans_options) == 4
    assert all(o.version_detection is True for o in scans_options)


@pytest.mark.parametrize(
    "nmap_agent_banner_script, os_detection",
    [({}, True), ({"os": True}, True), ({"os": False}, False)],
    indirect=["nmap_agent_banner_script"],
)
def testNmapAgent_whenScanningIp_followsTheOsArgumentAndDefaultsToOsDetection(
    nmap_agent_banner_script: nmap_agent.NmapAgent,
    os_detection: bool,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
    ipv4_msg: message.Message,
) -> None:
    """An IP is scanned with OS detection unless the os argument is false."""
    scans_options = _process_ip(
        nmap_agent_banner_script,
        mocker,
        ipv4_msg,
        [_ip_scan_output(SSH_PORT_XML)],
    )

    assert [o.os_detection for o in scans_options] == [os_detection]


@pytest.mark.parametrize(
    "nmap_agent_banner_script, os_detection",
    [({}, False), ({"os": True}, True), ({"os": False}, False)],
    indirect=["nmap_agent_banner_script"],
)
def testNmapAgent_whenScanningDomain_followsTheOsArgumentAndDefaultsToNoOsDetection(
    nmap_agent_banner_script: nmap_agent.NmapAgent,
    os_detection: bool,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
    tmp_path: pathlib.Path,
) -> None:
    """The service scan of a domain uses OS detection only when the os argument is true."""
    scans_options = _process_domain_with_open_ports(
        nmap_agent_banner_script, mocker, tmp_path, ["22"], [SSH_PORT_XML]
    )

    assert [o.os_detection for o in scans_options] == [os_detection]


@pytest.mark.parametrize(
    "nmap_agent_banner_script, service_scan_output",
    [
        (
            {"identify_web_port_services": False},
            subprocess.CalledProcessError(returncode=1, cmd="nmap"),
        ),
        ({"identify_web_port_services": False}, ({}, "failed service scan\n")),
        (
            {"identify_web_port_services": False},
            (
                xmltodict.parse('<nmaprun scanner="nmap"><runstats/></nmaprun>'),
                "failed service scan\n",
            ),
        ),
    ],
    indirect=["nmap_agent_banner_script"],
)
def testNmapAgent_whenIpServiceScanFails_emitsThePortsOnlyScan(
    nmap_agent_banner_script: nmap_agent.NmapAgent,
    service_scan_output: tuple[dict[str, Any], str] | Exception,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
    ipv4_msg: message.Message,
) -> None:
    """A failed, unparsable or host-less service scan keeps the ports-only scan, its web port names and OS."""
    _process_ip(
        nmap_agent_banner_script,
        mocker,
        ipv4_msg,
        [
            _ip_scan_output(
                SSH_PORT_BY_NUMBER_XML + ALL_WEB_PORTS_BY_NUMBER_XML, LINUX_OS_XML
            ),
            service_scan_output,
        ],
    )

    assert {
        (m.data["port"], m.data["service"])
        for m in agent_mock
        if m.selector == "v3.asset.ip.v4.port.service"
    } == {(22, "ssh"), (80, "http"), (443, "https"), (8080, "http"), (8443, "https")}
    assert ("Linux", "5.X") in {
        (m.data.get("library_name"), m.data.get("library_version"))
        for m in agent_mock
        if m.selector == "v3.fingerprint.ip.v4.service.library"
    }
    vulnerabilities = [m for m in agent_mock if m.selector == "v3.report.vulnerability"]
    assert len(vulnerabilities) > 0
    assert all(
        "failed service scan" not in m.data["technical_detail"] for m in vulnerabilities
    )


@pytest.mark.parametrize(
    "nmap_agent_banner_script",
    [{"identify_web_port_services": False, "os": False}],
    indirect=True,
)
def testNmapAgent_whenOsFalseAndWebPortServicesNotIdentified_scansIpInTwoStepsWithoutOsDetection(
    nmap_agent_banner_script: nmap_agent.NmapAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
    ipv4_msg: message.Message,
) -> None:
    """With os false, neither step of the two-step IP scan runs OS detection."""
    scans_options = _process_ip(
        nmap_agent_banner_script,
        mocker,
        ipv4_msg,
        [
            _ip_scan_output(SSH_PORT_BY_NUMBER_XML + WEB_PORTS_BY_NUMBER_XML),
            _ip_scan_output(SSH_PORT_XML),
        ],
    )

    assert [o.version_detection for o in scans_options] == [False, True]
    assert [o.os_detection for o in scans_options] == [False, False]


@pytest.mark.parametrize(
    "nmap_agent_banner_script",
    [{"identify_web_port_services": False}],
    indirect=True,
)
def testNmapAgent_whenWebPortServicesNotIdentifiedOnSingleIpv6_scansItInTwoStepsAsIpv6(
    nmap_agent_banner_script: nmap_agent.NmapAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
    ipv6_msg_without_mask: message.Message,
) -> None:
    """A single IPv6 address is scanned in two steps with its /128 mask and the -6 flag."""
    ip = "2001:470:1:18:1000::46"
    scan_hosts_mock = mocker.patch(
        "agent.nmap_wrapper.NmapWrapper.scan_hosts",
        side_effect=[
            _ip_scan_output(
                SSH_PORT_BY_NUMBER_XML + WEB_PORTS_BY_NUMBER_XML,
                ip=ip,
                addrtype="ipv6",
            ),
            _ip_scan_output(SSH_PORT_XML, ip=ip, addrtype="ipv6"),
        ],
    )
    wrapper_init_spy = mocker.spy(nmap_wrapper.NmapWrapper, "__init__")

    nmap_agent_banner_script.process(ipv6_msg_without_mask)

    assert [c.kwargs for c in scan_hosts_mock.call_args_list] == [
        {"hosts": ip, "mask": 128},
        {"hosts": ip, "mask": 128},
    ]
    scans_options = [
        c.kwargs["options"] if "options" in c.kwargs else c.args[1]
        for c in wrapper_init_spy.call_args_list
    ]
    assert [o.version_detection for o in scans_options] == [False, True]
    for scan_options in scans_options:
        command = nmap_wrapper.NmapWrapper(options=scan_options).construct_command_host(
            ip, 128
        )
        assert command[-2:] == ["-6", f"{ip}/128"]
    assert {
        (m.data["port"], m.data["service"])
        for m in agent_mock
        if m.selector == "v3.asset.ip.v6.port.service"
    } >= {(22, "ssh"), (80, "http"), (443, "https")}


def _library_names(messages: list[message.Message], selector: str) -> set[str]:
    """Library names of the messages with the selector."""
    return {m.data["library_name"] for m in messages if m.selector == selector}


def _port_banners(messages: list[message.Message]) -> set[str | None]:
    """Banners of the IPv4 port service messages."""
    return {
        m.data.get("banner")
        for m in messages
        if m.selector == "v3.asset.ip.v4.port.service"
    }


@pytest.mark.parametrize(
    "nmap_agent_banner_script",
    [{"report_banners_as_libraries": False}],
    indirect=True,
)
def testNmapAgent_whenBannersNotReportedAsLibrariesOnIp_emitsOnlyProductLibraries(
    nmap_agent_banner_script: nmap_agent.NmapAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
    ipv4_msg: message.Message,
) -> None:
    """An IP library fingerprint is emitted for the product only; the banner stays in the port service."""
    _process_ip(
        nmap_agent_banner_script, mocker, ipv4_msg, [_ip_scan_output(SSH_PORT_XML)]
    )

    assert _library_names(agent_mock, "v3.fingerprint.ip.v4.service.library") == {
        "OpenSSH"
    }
    assert _port_banners(agent_mock) == {"SSH-2.0-OpenSSH_8.9"}


@pytest.mark.parametrize(
    "nmap_agent_banner_script",
    [{"report_banners_as_libraries": False}],
    indirect=True,
)
def testNmapAgent_whenBannersNotReportedAsLibrariesOnDomain_emitsOnlyProductLibraries(
    nmap_agent_banner_script: nmap_agent.NmapAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
    tmp_path: pathlib.Path,
) -> None:
    """IP and domain library fingerprints are emitted for the products only; the banner stays in the port service."""
    _process_domain_with_open_ports(
        nmap_agent_banner_script, mocker, tmp_path, ["22", "80"], [PLAIN_PORTS_XML]
    )

    assert _library_names(agent_mock, "v3.fingerprint.ip.v4.service.library") == {
        "OpenSSH",
        "Pepyaka",
    }
    assert _library_names(agent_mock, "v3.fingerprint.domain_name.service.library") == {
        "OpenSSH",
        "Pepyaka",
    }
    assert "SSH-2.0-OpenSSH_8.9" in _port_banners(agent_mock)


def testNmapAgent_whenBannersReportedAsLibrariesByDefault_emitsBannerLibraries(
    nmap_agent_banner_script: nmap_agent.NmapAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
    tmp_path: pathlib.Path,
) -> None:
    """IP and domain library fingerprints are emitted for the products and the banner."""
    _process_domain_with_open_ports(
        nmap_agent_banner_script, mocker, tmp_path, ["22", "80"], [PLAIN_PORTS_XML]
    )

    assert _library_names(agent_mock, "v3.fingerprint.ip.v4.service.library") == {
        "OpenSSH",
        "Pepyaka",
        "SSH-2.0-OpenSSH_8.9",
    }
    assert _library_names(agent_mock, "v3.fingerprint.domain_name.service.library") == {
        "OpenSSH",
        "Pepyaka",
        "SSH-2.0-OpenSSH_8.9",
    }
    assert "SSH-2.0-OpenSSH_8.9" in _port_banners(agent_mock)


def testGetServiceLibraries_whenBannersNotReportedAsLibraries_returnsOnlyProducts() -> (
    None
):
    """The parser drops the banner entries of the IP and domain library fingerprints."""
    scan_results, _ = _ip_scan_output(SSH_PORT_XML)

    ip_libraries = result_parser.get_service_libraries(
        scan_results, report_banners_as_libraries=False
    )
    domain_libraries = result_parser.get_domain_name_service_library_fingerprints(
        scan_results, "a.hosted.app", report_banners_as_libraries=False
    )

    assert [library["library_name"] for library in ip_libraries] == ["OpenSSH"]
    assert [library["library_name"] for library in domain_libraries] == ["OpenSSH"]


def testGetOpenPortsScansOptions_whenAllPortsAreOpen_collapsesPortsIntoRanges() -> None:
    """The -p value of a host with every port open stays short instead of listing each port."""
    options = nmap_options.NmapOptions(ports="1-100")
    open_ports = [str(port) for port in range(1, 65536)]

    scans_options = nmap_options.get_open_ports_scans_options(
        options=options, open_ports=open_ports
    )

    assert [o.ports for o in scans_options] == ["1-65535"]


def testGetOpenPortsScansOptions_whenPortsAreScattered_keepsSinglePortsAndRanges() -> (
    None
):
    """Consecutive open ports become ranges and isolated ports stay as they are."""
    options = nmap_options.NmapOptions()

    scans_options = nmap_options.get_open_ports_scans_options(
        options=options, open_ports=["22", "80", "81", "82", "443"]
    )

    assert [o.ports for o in scans_options] == ["22,80-82,443"]


def testGetOpenPortsScansOptions_whenEveryOddPortIsOpen_splitsPortsUnderTheArgumentBudget() -> (
    None
):
    """Ports that cannot be collapsed into ranges are spread over several scans, each with a bounded -p value."""
    options = nmap_options.NmapOptions()
    open_ports = [str(port) for port in range(1, 65536, 2)]

    scans_options = nmap_options.get_open_ports_scans_options(
        options=options, open_ports=open_ports
    )

    assert len(scans_options) > 1
    scanned_ports = []
    for scan_options in scans_options:
        assert scan_options.ports is not None
        assert len(scan_options.ports) <= nmap_options.MAX_PORTS_ARGUMENT_LENGTH
        scanned_ports.extend(scan_options.ports.split(","))
    assert sorted(scanned_ports, key=int) == open_ports


@pytest.mark.parametrize(
    "nmap_agent_banner_script",
    [{"os": True}],
    indirect=True,
)
def testNmapAgent_whenOpenPortsExceedArgumentBudget_scansEveryChunkWithOsDetectionOnFirstOnly(
    nmap_agent_banner_script: nmap_agent.NmapAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
    tmp_path: pathlib.Path,
) -> None:
    """The open ports are spread over several scans, covering all of them, and only the first runs OS detection."""
    mocker.patch.object(nmap_options, "MAX_PORTS_ARGUMENT_LENGTH", 6)
    open_ports = ["22", "24", "26", "28", "30"]

    scans_options = _process_domain_with_open_ports(
        nmap_agent_banner_script,
        mocker,
        tmp_path,
        open_ports,
        [
            "".join(
                f'<port protocol="tcp" portid="{port}"><state state="open"/>'
                '<service name="unknown"/></port>'
                for port in chunk
            )
            for chunk in (open_ports[:2], open_ports[2:4], open_ports[4:])
        ],
    )

    assert [o.ports for o in scans_options] == ["22,24", "26,28", "30"]
    assert [o.os_detection for o in scans_options] == [True, False, False]
    assert sorted(
        m.data["port"]
        for m in agent_mock
        if m.selector == "v3.asset.domain_name.service"
    ) == [22, 24, 26, 28, 30]


def build_unknown_port_xml(port: str) -> str:
    """Port entry of an open port whose service is unknown."""
    return (
        f'<port protocol="tcp" portid="{port}"><state state="open"/>'
        '<service name="unknown"/></port>'
    )


@pytest.mark.parametrize(
    "nmap_agent_banner_script",
    [{"identify_web_port_services": False}],
    indirect=True,
)
def testNmapAgent_whenIpOpenPortsExceedArgumentBudget_scansEveryChunkWithoutOsDetection(
    nmap_agent_banner_script: nmap_agent.NmapAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
    ipv4_msg: message.Message,
) -> None:
    """The service scan of an IP is spread over several scans, which together cover every open port."""
    mocker.patch.object(nmap_options, "MAX_PORTS_ARGUMENT_LENGTH", 6)

    scans_options = _process_ip(
        nmap_agent_banner_script,
        mocker,
        ipv4_msg,
        [
            _ip_scan_output(
                "".join(
                    build_unknown_port_xml(port)
                    for port in ["22", "24", "26", "80", "443"]
                ),
                LINUX_OS_XML,
            ),
            _ip_scan_output(
                build_unknown_port_xml("22") + build_unknown_port_xml("24")
            ),
            _ip_scan_output(build_unknown_port_xml("26")),
        ],
    )

    assert [o.ports for o in scans_options[1:]] == ["22,24", "26"]
    assert [o.os_detection for o in scans_options] == [True, False, False]
    assert {
        (m.data["port"], m.data["service"])
        for m in agent_mock
        if m.selector == "v3.asset.ip.v4.port.service"
    } == {
        (22, "unknown"),
        (24, "unknown"),
        (26, "unknown"),
        (80, "http"),
        (443, "https"),
    }
