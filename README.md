
<h1 align="center">Agent Nmap</h1>

<p align="center">
<img src="https://img.shields.io/badge/License-Apache_2.0-brightgreen.svg">
<img src="https://img.shields.io/github/languages/top/ostorlab/agent_nmap">
<img src="https://img.shields.io/badge/PRs-welcome-brightgreen.svg">
</p>

_Nmap is an agent responsible for network discovery and security auditing (wraps around the Nmap tool)._

---

<p align="center">
<img src="https://github.com/Ostorlab/agent_nmap/blob/main/images/logo.png" alt="agent-nmap" />
</p>

This repository is an implementation of [OXO Agent](https://pypi.org/project/ostorlab/) for [Nmap](https://nmap.org/) (the Network Mapper).

## Getting Started
To perform your first scan, simply run the following command.
```shell
oxo scan run --install --agent agent/ostorlab/nmap ip 8.8.8.8
```

This command will download and install `agent/ostorlab/nmap` and target the ip `8.8.8.8`.
For more information, please refer to the [OXO Documentation](https://oxo.ostorlab.co/docs)


## Usage

Agent Nmap can be installed directly from the oxo agent store or built from this repository.

Supported agent flags:

* `fast_mode` (`-F`): Fast mode scans fewer ports than the default mode.
* `ports` (`-p`): List of ports to scan.
* `top_ports` (`--top-ports`): Top ports to scan.
* `no_ping` (`-Pn`): Treat all hosts as online, skip host discovery.
* `version_info` (`-sV`): Probe open ports to determine service/version info.
* `version_detection_intensity` (`--version-intensity`): Version detection intensity from 0 (light) to 9 (all probes).
* `timing_template` (`-Tx`): Template of timing settings (T0, T1, ... T5)..
* `script_default` (`-sC`): Script scan, equivalent to --script=default.
* `scripts` (`--script`): List of scripts to run using Nmap.
* `os` (`-O`): Guess the operating system of the target. When unset, OS detection runs for IP assets and is skipped for domain names. Set `os: false` to disable it on IP assets, or `os: true` to enable it on domain names. On a domain, OS detection runs with the service scan of its open ports, so with `identify_web_port_services: false` a domain whose only open ports are web ports gets none.
* `identify_web_port_services`: Run version detection and scripts on the web ports (80, 443, 8080, 8443) of domain IPs and IP assets. Default: true.
  * When false, the web ports of domain IPs and single-address IP assets are scanned for open/closed state only (no version detection, no scripts) and reported as http (80, 8080) or https (443, 8443); every other open port keeps the full service scan.
  * A single-address IP asset is then scanned in two steps: a ports-only scan with OS detection (unless `os` is false), followed, only when it has any, by a service scan of its open ports other than the web ports.
  * IP ranges keep the single scan, including version detection and scripts on their web ports.
* `skip_banner_on_web_ports` (`--script-args banner.ports`): Run the banner script on every port but the web ports (80, 443, 8080, 8443). Default: false.
* `report_network_scan_findings`: Report the open ports as a Network Port Scan vulnerability; when false, the vulnerability is not reported, but the open ports are still emitted as services and fingerprints. Default: true.
* `report_banners_as_libraries`: For each port with a banner script output, emit the banner as an additional service library fingerprint, alongside the product library fingerprint; when false, the banner is sent only in the port service message. Default: true.


 ### Install directly from OXO agent store

 ```shell
 oxo agent install agent/ostorlab/nmap
 ```

You can then run the agent with the following command:
`oxo scan run --agent agent/ostorlab/nmap ip 8.8.8.8`


### Build directly from the repository

 1. To build the nmap agent you need to have [oxo](https://pypi.org/project/ostorlab/) installed in your machine. If you have already installed oxo, you can skip this step.

```shell
pip3 install ostorlab
```

 2. Clone this repository.

```shell
git clone https://github.com/Ostorlab/agent_nmap.git && cd agent_nmap
```

 3. Build the agent image using oxo cli.

 ```shell
 oxo agent build --file=ostorlab.yaml
 ```
 You can pass the optional flag `--organization` to specify your organisation. The organization is empty by default.

 4. Run the agent using on of the following commands:
	 * If you did not specify an organization when building the image:
	  ```shell
	  oxo scan run --agent agent//nmap ip 8.8.8.8
	  ```
	 * If you specified an organization when building the image:
	  ```shell
	  oxo scan run --agent agent/[ORGANIZATION]/nmap ip 8.8.8.8
	  ```


## License
[Apache](./LICENSE)

