# Dynamic analysis

Use a disposable Windows guest. Never detonate on your daily system. These steps have not been
verified end to end against a real guest; please report what breaks.

## libvirt guest

`guest/lab.sh` builds the guest from a Windows Server 2022 evaluation ISO: the isolated network,
an unattended install, Python, Sysmon, the agent and a `clean` snapshot. It needs `virt-install`,
`xorriso`, `curl`, `unzip` and about 25 GB free.

```bash
guest/lab.sh /path/to/SERVER_EVAL_x64FRE_en-us.iso /path/to/vm-folder
```

It asks you for a guest password, writes the agent token to `~/.local/share/blackice/lab.env`,
and uses `sudo` once to redirect the guest's DNS and HTTP to the simulator. After a host reboot,
run `sudo guest/redirect.sh` again.

```bash
set -a; . ~/.local/share/blackice/lab.env; set +a; uv run blackice detonate sample.exe
```

`detonate` checks the isolation, reverts to `clean`, answers DNS and HTTP with simulated
services, records packets, runs the sample, collects events, reverts again and correlates.
Everything from the run is in `~/.local/share/blackice/runs/<sha256>`: `events.xml`,
`services.jsonl` (requests to the simulated services) and `capture.pcapng`.

Packet capture uses `dumpcap`, which your user may run after joining the `wireshark` group.
Without it the run continues and says that nothing was captured.

## Windows Sandbox

`guest/sandbox.wsb` starts a sandbox with networking disabled, runs one sample and writes
`events.xml` to the output folder. Instructions are at the top of the file. Attach the result:

```bash
uv run blackice events sample.exe events.xml
```

## What is collected

Sysmon (process, network, DNS, registry, file, pipe, driver, remote thread and process access),
Security, System and PowerShell event logs, and the ETW `Kernel-Audit-API-Calls` provider for
`OpenProcess`, `OpenThread`, `SetThreadContext` and `TerminateProcess` calls.
