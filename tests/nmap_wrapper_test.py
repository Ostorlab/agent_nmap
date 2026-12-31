"""Nmap wrapper unit tests"""

import pathlib
from unittest import mock

import pytest
from pytest_mock import plugin

import agent.nmap_agent
from agent import nmap_options
from agent import nmap_wrapper


def testNmapWrapper_whenFastMode_returnCommand(
    nmap_agent_fast_mode: agent.nmap_agent.NmapAgent,
) -> None:
    args = nmap_agent_fast_mode.args
    options = nmap_options.NmapOptions(
        dns_resolution=False,
        ports=args.get("ports"),
        top_ports=args.get("top_ports"),
        fast_mode=args.get("fast_mode", False),
        no_ping=args.get("no_ping", False),
        timing_template=nmap_options.TimingTemplate[args["timing_template"]],
        scripts=args.get("scripts"),
        script_default=args.get("script_default", False),
        version_detection=args.get("version_info", False),
    )
    client = nmap_wrapper.NmapWrapper(options)

    command = client.construct_command_host("127.0.0.1", 24)

    assert command == [
        "nmap",
        "-O",
        "-sV",
        "-n",
        "-F",
        "-T5",
        "-sS",
        "--script",
        "banner",
        "-sC",
        "-oX",
        "/tmp/xmloutput",
        "-oN",
        "/tmp/normal",
        "127.0.0.1/24",
    ]


def testNmapWrapper_whenTopPortsUsed_returnCommand(
    nmap_agent_top_ports: agent.nmap_agent.NmapAgent,
) -> None:
    args = nmap_agent_top_ports.args
    options = nmap_options.NmapOptions(
        dns_resolution=False,
        ports=args.get("ports"),
        top_ports=args.get("top_ports"),
        fast_mode=args.get("fast_mode", False),
        no_ping=args.get("no_ping", False),
        timing_template=nmap_options.TimingTemplate[args["timing_template"]],
        scripts=args.get("scripts"),
        script_default=args.get("script_default", False),
        version_detection=args.get("version_info", False),
    )
    client = nmap_wrapper.NmapWrapper(options)

    command = client.construct_command_host("127.0.0.1", 24)

    assert command == [
        "nmap",
        "-O",
        "-sV",
        "-n",
        "--top-ports",
        "420",
        "-T5",
        "-sS",
        "--script",
        "banner",
        "-sC",
        "-oX",
        "/tmp/xmloutput",
        "-oN",
        "/tmp/normal",
        "127.0.0.1/24",
    ]


def testNmapWrapper_whenAllTopPortsUsed_returnCommand(
    nmap_agent_all_ports: agent.nmap_agent.NmapAgent,
) -> None:
    args = nmap_agent_all_ports.args
    options = nmap_options.NmapOptions(
        dns_resolution=False,
        ports=args.get("ports"),
        top_ports=args.get("top_ports"),
        fast_mode=args.get("fast_mode", False),
        no_ping=args.get("no_ping", False),
        timing_template=nmap_options.TimingTemplate[args["timing_template"]],
        scripts=args.get("scripts"),
        script_default=args.get("script_default", False),
        version_detection=args.get("version_info", False),
    )
    client = nmap_wrapper.NmapWrapper(options)

    command = client.construct_command_host("127.0.0.1", 24)

    assert command == [
        "nmap",
        "-O",
        "-sV",
        "-n",
        "-p",
        "0-65535",
        "-T5",
        "-sS",
        "--script",
        "banner",
        "-sC",
        "-oX",
        "/tmp/xmloutput",
        "-oN",
        "/tmp/normal",
        "127.0.0.1/24",
    ]


def testNmapWrapperParseOutput_whenXmlIsInvalid_catchesAndReturnEmptyDict() -> None:
    """Tests parsing invalid XML output scan results. Should catch the error and re-raise it."""
    invalid_xml = (pathlib.Path(__file__).parent / "malformed_output.xml").read_text()

    with mock.patch("agent.nmap_wrapper.logger") as mock_logger:
        parsed_output = nmap_wrapper.parse_output(invalid_xml)

        assert parsed_output == {}

        mock_logger.error.assert_called_once_with(
            "Error parsing XML output: %s - XML output: %s", mock.ANY, invalid_xml
        )


def testNmapWrapperParseOutput_whenXmlIsValid_returnsParsedXml() -> None:
    """Checks that XML output scan results are correctly parsed to a dict."""
    valid_xml = (
        pathlib.Path(__file__).parent / "fake_output_with_down_host.xml"
    ).read_text()
    parsed_output = nmap_wrapper.parse_output(valid_xml)

    assert {
        "nmaprun": {
            "@scanner": "nmap",
            "@args": "nmap -sV -n -F -T5 -sT -sU -script banner -sC -oX /tmp/xmloutput -oN /tmp/normal des.zappos",
            "@start": "1675420948",
            "@startstr": "Fri Feb  3 11:42:28 2023",
            "@version": "7.80",
            "@xmloutputversion": "1.04",
            "scaninfo": [
                {
                    "@type": "connect",
                    "@protocol": "tcp",
                    "@numservices": "100",
                    "@services": "7,9,13,21-23,25-26,37,53,79-81,88,106,110-111,113,119,135,139,143-144,179,199,389,"
                    "427,443-445,465,513-515,543-544,548,554,587,631,646,873,990,993,995,1025-1029,1110,"
                    "1433,1720,1723,1755,1900,2000-2001,2049,2121,2717,3000,3128,3306,3389,3986,4899,5000,"
                    "5009,5051,5060,5101,5190,5357,5432,5631,5666,5800,5900,6000-6001,6646,7070,8000,"
                    "8008-8009,8080-8081,8443,8888,9100,9999-10000,32768,49152-49157",
                },
                {
                    "@type": "udp",
                    "@protocol": "udp",
                    "@numservices": "100",
                    "@services": "7,9,17,19,49,53,67-69,80,88,111,120,123,135-139,158,161-162,177,427,443,445,497,500,"
                    "514-515,518,520,593,623,626,631,996-999,1022-1023,1025-1030,1433-1434,1645-1646,1701,"
                    "1718-1719,1812-1813,1900,2000,2048-2049,2222-2223,3283,3456,3703,4444,4500,5000,5060,"
                    "5353,5632,9200,10000,17185,20031,30718,31337,32768-32769,32771,32815,33281,"
                    "49152-49154,49156,49181-49182,49185-49186,49188,49190-49194,49200-49201,65024",
                },
            ],
            "verbose": {"@level": "0"},
            "debugging": {"@level": "0"},
            "runstats": {
                "finished": {
                    "@time": "1675420948",
                    "@timestr": "Fri Feb  3 11:42:28 2023",
                    "@elapsed": "0.37",
                    "@summary": "Nmap done at Fri Feb  3 11:42:28 2023; 0 IP addresses (0 hosts up) scanned in 0.37 "
                    "seconds",
                    "@exit": "success",
                },
                "hosts": {"@up": "0", "@down": "0", "@total": "0"},
            },
        }
    } == parsed_output


def testNmapWrapper_whenTcpSynPingPortsIsUsed_returnCommand(
    nmap_agent_fast_mode: agent.nmap_agent.NmapAgent,
) -> None:
    args = nmap_agent_fast_mode.args
    options = nmap_options.NmapOptions(
        dns_resolution=False,
        ports=args.get("ports"),
        top_ports=args.get("top_ports"),
        fast_mode=args.get("fast_mode", False),
        no_ping=args.get("no_ping", False),
        tcp_syn_ping_ports=args.get("tcp_syn_ping_ports"),
        timing_template=nmap_options.TimingTemplate[args["timing_template"]],
        scripts=args.get("scripts"),
        script_default=args.get("script_default", False),
        version_detection=args.get("version_info", False),
    )
    client = nmap_wrapper.NmapWrapper(options)

    command = client.construct_command_host("127.0.0.1", 24)

    assert command == [
        "nmap",
        "-O",
        "-sV",
        "-n",
        "-F",
        "-T5",
        "-sS",
        "-PS21,22,25,53,68,80,110,123,143,443,465,631,993,995,3306,3389,8080",
        "--script",
        "banner",
        "-sC",
        "-oX",
        "/tmp/xmloutput",
        "-oN",
        "/tmp/normal",
        "127.0.0.1/24",
    ]


def testNmapWrapper_whenDiscoveringOpenPorts_runsPortOnlyScanOnIpAndReturnsOpenPorts(
    mocker: plugin.MockerFixture,
) -> None:
    xml_output = (
        '<nmaprun><host><address addr="35.219.200.16" addrtype="ipv4"/><ports>'
        '<port protocol="tcp" portid="443"><state state="open"/></port>'
        '<port protocol="tcp" portid="80"><state state="open"/></port>'
        '<port protocol="tcp" portid="22"><state state="filtered"/></port>'
        "</ports></host></nmaprun>"
    )
    run_mock = mocker.patch("subprocess.run")
    mocker.patch("builtins.open", mocker.mock_open(read_data=xml_output))
    options = nmap_options.NmapOptions(
        dns_resolution=False,
        ports="0-65535",
        timing_template=nmap_options.TimingTemplate.T5,
        scripts=None,
        script_default=False,
        version_detection=False,
        os_detection=False,
        no_ping=False,
        host_timeout=900,
    )
    client = nmap_wrapper.NmapWrapper(options)

    open_ports = client.discover_open_ports("35.219.200.16")

    assert open_ports == ["80", "443"]
    assert run_mock.call_args.args[0] == [
        "nmap",
        "-n",
        "-p",
        "0-65535",
        "-T5",
        "-sS",
        "--host-timeout",
        "900",
        "-oX",
        "/tmp/xmloutput",
        "-oN",
        "/tmp/normal",
        "35.219.200.16/32",
    ]


def testNmapWrapper_whenScanningDomainOverIpv6_addsIpv6FlagBeforeDomain(
    mocker: plugin.MockerFixture,
) -> None:
    run_mock = mocker.patch("subprocess.run")
    mocker.patch("builtins.open", mocker.mock_open(read_data="<nmaprun></nmaprun>"))
    options = nmap_options.NmapOptions(
        dns_resolution=False,
        ports="443",
        timing_template=nmap_options.TimingTemplate.T5,
        scripts=None,
        script_default=False,
        version_detection=True,
        os_detection=False,
        no_ping=True,
    )
    client = nmap_wrapper.NmapWrapper(options)

    client.scan_domain(domain_name="ipv6.ostorlab.co", is_ipv6=True)

    assert run_mock.call_args.args[0] == [
        "nmap",
        "-sV",
        "-n",
        "-p",
        "443",
        "-T5",
        "-sS",
        "-Pn",
        "-oX",
        "/tmp/xmloutput",
        "-oN",
        "/tmp/normal",
        "-6",
        "ipv6.ostorlab.co",
    ]


def testNmapWrapper_whenScanningDomainOverIpv4_doesNotAddIpv6Flag(
    mocker: plugin.MockerFixture,
) -> None:
    run_mock = mocker.patch("subprocess.run")
    mocker.patch("builtins.open", mocker.mock_open(read_data="<nmaprun></nmaprun>"))
    options = nmap_options.NmapOptions(
        dns_resolution=False,
        ports="443",
        timing_template=nmap_options.TimingTemplate.T5,
        scripts=None,
        script_default=False,
        version_detection=True,
        os_detection=False,
        no_ping=True,
    )
    client = nmap_wrapper.NmapWrapper(options)

    client.scan_domain(domain_name="ostorlab.co")

    assert "-6" not in run_mock.call_args.args[0]
    assert run_mock.call_args.args[0][-1] == "ostorlab.co"


@pytest.mark.parametrize(
    "entry_point", ["scan_hosts", "discover_open_ports", "scan_domain"]
)
def testNmapWrapper_whenOutputHoldsNonUtf8Bytes_returnsResults(
    mocker: plugin.MockerFixture, tmp_path: pathlib.Path, entry_point: str
) -> None:
    """Non-UTF-8 bytes in the nmap output files are replaced instead of raising."""
    xml_path = tmp_path / "xmloutput"
    normal_path = tmp_path / "normal"
    xml_path.write_bytes(
        b'<nmaprun><host><address addr="35.219.200.16" addrtype="ipv4"/><ports>'
        b'<port protocol="tcp" portid="80"><state state="open"/>'
        b'<service banner="\xd0"/></port></ports></host></nmaprun>'
    )
    normal_path.write_bytes(b"banner: \xd0")
    mocker.patch("subprocess.run")
    mocker.patch.object(nmap_wrapper, "XML_OUTPUT_PATH", str(xml_path))
    mocker.patch.object(nmap_wrapper, "NORMAL_OUTPUT_PATH", str(normal_path))
    options = nmap_options.NmapOptions(
        dns_resolution=False,
        ports="443",
        timing_template=nmap_options.TimingTemplate.T5,
        scripts=None,
        script_default=False,
        version_detection=True,
        os_detection=False,
        no_ping=True,
    )
    client = nmap_wrapper.NmapWrapper(options)

    if entry_point == "discover_open_ports":
        assert client.discover_open_ports("35.219.200.16") == ["80"]
        return
    if entry_point == "scan_hosts":
        scan_results, normal_results = client.scan_hosts("35.219.200.16", 32)
    else:
        scan_results, normal_results = client.scan_domain(domain_name="ostorlab.co")

    assert "nmaprun" in scan_results
    assert normal_results.startswith("banner: ")


def testNmapWrapper_whenDiscoveryOutputCannotBeParsed_raisesOutputParsingError(
    mocker: plugin.MockerFixture,
) -> None:
    mocker.patch("subprocess.run")
    mocker.patch(
        "builtins.open", mocker.mock_open(read_data="<nmaprun><host><ports><port")
    )
    client = nmap_wrapper.NmapWrapper(nmap_options.NmapOptions(ports="0-65535"))

    with pytest.raises(nmap_wrapper.OutputParsingError):
        client.discover_open_ports("35.219.200.16")


NO_ROUTE_SYN_SCAN_XML = (
    '<nmaprun><target specification="2001:db8::3" status="skipped" reason="invalid"/>'
    '<runstats><hosts up="0" down="0" total="0"/></runstats></nmaprun>'
)
NO_ROUTE_CONNECT_SCAN_XML = (
    '<nmaprun><host><status state="up" reason="user-set"/><ports>'
    '<extraports state="filtered" count="65535">'
    '<extrareasons reason="net-unreach" count="65535"/></extraports>'
    '<port protocol="tcp" portid="80">'
    '<state state="filtered" reason="net-unreach"/></port></ports></host>'
    '<runstats><hosts up="1" down="0" total="1"/></runstats></nmaprun>'
)
DOWN_HOST_XML = (
    '<nmaprun><host><status state="down" reason="no-response"/></host>'
    '<runstats><hosts up="0" down="1" total="1"/></runstats></nmaprun>'
)
FILTERED_HOST_XML = (
    '<nmaprun><host><status state="up" reason="user-set"/><ports>'
    '<extraports state="filtered" count="65535">'
    '<extrareasons reason="no-response" count="65534"/>'
    '<extrareasons reason="net-unreach" count="1"/></extraports></ports></host>'
    '<runstats><hosts up="1" down="0" total="1"/></runstats></nmaprun>'
)


@pytest.mark.parametrize(
    "xml_output", [NO_ROUTE_SYN_SCAN_XML, NO_ROUTE_CONNECT_SCAN_XML]
)
def testNmapWrapper_whenNoRouteToTarget_raisesNoRouteError(
    mocker: plugin.MockerFixture, xml_output: str
) -> None:
    """Nmap exits with 0 when it has no route, which must not read as a target without open ports."""
    mocker.patch("subprocess.run")
    mocker.patch("builtins.open", mocker.mock_open(read_data=xml_output))
    client = nmap_wrapper.NmapWrapper(nmap_options.NmapOptions(ports="0-65535"))

    with pytest.raises(nmap_wrapper.NoRouteError, match="no route to 2001:db8::3"):
        client.discover_open_ports("2001:db8::3")
    with pytest.raises(nmap_wrapper.NoRouteError, match="no route to 2001:db8::3/128"):
        client.scan_hosts("2001:db8::3", 128)


@pytest.mark.parametrize("xml_output", [DOWN_HOST_XML, FILTERED_HOST_XML])
def testNmapWrapper_whenTargetIsDownOrFiltered_returnsNoOpenPorts(
    mocker: plugin.MockerFixture, xml_output: str
) -> None:
    mocker.patch("subprocess.run")
    mocker.patch("builtins.open", mocker.mock_open(read_data=xml_output))
    client = nmap_wrapper.NmapWrapper(nmap_options.NmapOptions(ports="0-65535"))

    assert client.discover_open_ports("2001:db8::3") == []
    assert "nmaprun" in client.scan_hosts("2001:db8::3", 128)[0]


def testNmapWrapper_whenVersionIntensityIsSet_addsVersionIntensityAfterVersionDetection(
    mocker: plugin.MockerFixture,
) -> None:
    run_mock = mocker.patch("subprocess.run")
    mocker.patch("builtins.open", mocker.mock_open(read_data="<nmaprun></nmaprun>"))
    options = nmap_options.NmapOptions(
        dns_resolution=False,
        ports="443",
        timing_template=nmap_options.TimingTemplate.T4,
        scripts=None,
        script_default=False,
        version_detection=True,
        version_intensity=2,
        os_detection=False,
        no_ping=True,
    )
    client = nmap_wrapper.NmapWrapper(options)

    client.scan_domain(domain_name="ostorlab.co")

    assert run_mock.call_args.args[0] == [
        "nmap",
        "-sV",
        "--version-intensity",
        "2",
        "-n",
        "-p",
        "443",
        "-T4",
        "-sS",
        "-Pn",
        "-oX",
        "/tmp/xmloutput",
        "-oN",
        "/tmp/normal",
        "ostorlab.co",
    ]


def testNmapOptions_whenVersionDetectionIsOff_doesNotAddVersionIntensity() -> None:
    options = nmap_options.NmapOptions(
        dns_resolution=False,
        ports="443",
        scripts=None,
        version_detection=False,
        version_intensity=2,
        os_detection=False,
    )

    assert "--version-intensity" not in options.command_options


def testNmapOptions_whenVersionIntensityIsNotSet_doesNotAddVersionIntensity() -> None:
    options = nmap_options.NmapOptions(
        dns_resolution=False,
        ports="443",
        scripts=None,
        version_detection=True,
        os_detection=False,
    )

    assert "-sV" in options.command_options
    assert "--version-intensity" not in options.command_options


def testNmapOptions_whenBannerPortsSet_limitsTheBannerScriptToThesePorts() -> None:
    options = nmap_options.NmapOptions(
        dns_resolution=False,
        ports="443",
        scripts=["banner"],
        os_detection=False,
        banner_ports="1-79",
    )

    command_options = options.command_options

    script_index = command_options.index("--script")
    assert command_options[script_index : script_index + 4] == [
        "--script",
        "banner",
        "--script-args",
        "banner.ports=1-79",
    ]


def testNmapOptions_whenBannerRunsThroughACategory_addsBannerPorts() -> None:
    options = nmap_options.NmapOptions(
        dns_resolution=False,
        ports="443",
        scripts=["discovery"],
        os_detection=False,
        banner_ports="1-79",
    )

    command_options = options.command_options

    args_index = command_options.index("--script-args")
    assert command_options[args_index + 1] == "banner.ports=1-79"


def testNmapOptions_whenBannerScriptDoesNotRun_doesNotAddBannerPorts() -> None:
    options = nmap_options.NmapOptions(
        dns_resolution=False,
        ports="443",
        scripts=None,
        os_detection=False,
        banner_ports="1-79",
    )

    assert "--script-args" not in options.command_options


def testGetPortsExceptWebPorts_returnsEveryPortButTheWebPorts() -> None:
    assert (
        nmap_options.get_ports_except_web_ports()
        == "1-79,81-442,444-8079,8081-8442,8444-65535"
    )
