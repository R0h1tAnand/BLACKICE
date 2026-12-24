# BLACKICE

A local workstation for Windows malware analysis and reverse engineering. It joins PE analysis,
Ghidra, capa, FLOSS and runtime telemetry, and every finding it reports carries evidence you can
check: an address, a disassembly line, an event record or an extracted string.

![Findings for a test binary, correlated with synthetic telemetry](docs/images/overview.png)

## What it does

| Area | Features |
|---|---|
| PE structure | Headers, sections, entropy map, imports, exports, resources, TLS callbacks, overlay, mitigations, imphash |
| Reverse engineering | Ghidra functions, cross references, control-flow graphs, decompilation, suspicious-function ranking, version diffing |
| Capabilities | capa rules, FLOSS obfuscated strings, grouped Windows API behaviour |
| Behaviour | Sysmon, Event Log and ETW import, traced API calls tied to the function that made them, simulated DNS and HTTP, packet capture, process tree, timeline, correlation with static findings |
| Intelligence | ATT&CK mapping, IOCs, YARA and Sigma generation, STIX 2.1, sample similarity, HTML and Markdown reports |
| Windows research | Driver IOCTL inventory, service and pipe checks, C/C++ source review, fuzzing of your own test targets |

![Function ranking and decompilation](docs/images/code.png)

## Requirements

- [uv](https://docs.astral.sh/uv/) 0.14 or newer and Python 3.12
- [Ghidra](https://github.com/NationalSecurityAgency/ghidra) 12 with its JDK. Set
  `GHIDRA_INSTALL_DIR` if it is not in `/usr/share/ghidra`
- Node.js 20.9 or newer for the dashboard
- For detonation: a Windows guest under libvirt ([setup](docs/dynamic-analysis.md))

## Install

```bash
git clone https://github.com/R0h1tAnand/BLACKICE.git
cd BLACKICE
uv sync --all-packages
uv run blackice setup
uv run blackice doctor
```

`setup` downloads the capa rules, capa signatures and MITRE ATT&CK data.

## Use

```bash
uv run blackice analyze sample.exe
```

For the dashboard, run the API and the web app in two terminals, then open
<http://localhost:3000>.

```bash
uv run blackice-api
```

```bash
cd web && npm ci && npm run build && npm start
```

The full command list is in [docs/usage.md](docs/usage.md).

## Safety

Static analysis never executes the file. Do not run unknown samples on your own system:
detonation belongs in a disposable guest with no route out, and `blackice detonate` refuses a
guest that has one. The API has no login and listens on 127.0.0.1 only.

## Status

The static pipeline, research modules and dashboard are tested against programs built from
`tests/samples`. Detonation is tested end to end on a Windows Server 2022 guest with harmless
64-bit and 32-bit programs from the same folder: rollback, event collection, API tracing, packet
capture and correlation. The simulated DNS and HTTP services have not yet answered a real guest,
and the Windows Sandbox files have not been run.

## License

[Apache-2.0](LICENSE)
