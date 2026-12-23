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
set -a; . ~/.local/share/blackice/lab.env; set +a; uv run blackice detonate sample.exe --domain blackice-win --dns-port 5353 --http-port 8080
```

`detonate` checks the isolation, reverts to `clean`, answers DNS and HTTP with simulated
services, runs the sample, collects events, reverts again and correlates. Service requests are
logged to `runs/<sha256>/services.jsonl`.

For packet capture, run `tcpdump -i virbr-bice -w run.pcap` on the host during the run.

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
