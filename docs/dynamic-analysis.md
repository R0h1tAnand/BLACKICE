# Dynamic analysis

Use a disposable Windows guest. Never detonate on your daily system. The README lists what has
been tested on a real guest.

## libvirt guest

`guest/lab.sh` builds the guest from a Windows Server 2022 evaluation ISO: the isolated network,
an unattended install, Python, Sysmon, the agent and a `clean` snapshot. It needs `virt-install`,
`xorriso`, `curl`, `unzip`, `setfacl`, the mingw-w64 compilers for x86-64 and i686, and about 25 GB free.

```bash
guest/lab.sh /path/to/SERVER_EVAL_x64FRE_en-us.iso /path/to/vm-folder
```

It asks you for a guest password, writes the agent token to `~/.local/share/blackice/lab.env`,
and uses `sudo` once to redirect the guest's DNS and HTTP to the simulator. After a host reboot,
run `sudo guest/redirect.sh` again.

If `ufw` is active, `redirect.sh` also allows ports 10053/udp and 10080/tcp on the host's address
in the isolated network, from its bridge only. Those rules stay until you delete them with
`sudo ufw status numbered` and `sudo ufw delete <number>`. With another firewall, allow the same
two ports, or the guest gets no answers. `detonate` tells you when no request arrived.

```bash
set -a; . ~/.local/share/blackice/lab.env; set +a; uv run blackice detonate sample.exe
```

`detonate` checks the isolation, reverts to `clean`, answers DNS and HTTP with simulated
services, records packets, runs the sample, collects events, reverts again and correlates.
A reverted guest wakes up at the time of its snapshot, so the agent first takes the host's time.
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

### API calls

`guest/tracer.c` runs the sample as a debugger would and logs about 80 calls used for injection,
persistence, networking, downloads, secrets and evasion, with their arguments. Each call carries
its return address, so BLACKICE names the function in the sample that made it. It follows child
processes of the same architecture and leaves out calls made by Windows' own DLLs.

It has limits. A sample can detect breakpoints or timing, direct system calls bypass it, and
children of the other architecture are not traced. To run without it, delete
`C:\blackice\tracer64.exe` and `tracer32.exe` in the guest and retake the snapshot.
