# Dynamic analysis

Use a disposable Windows guest. Never detonate on your daily system. These steps have not been
verified end to end against a real guest; please report what breaks.

## libvirt guest

1. Create the isolated network. It has no `<forward>` element, so nothing leaves the host.

   ```bash
   virsh -c qemu:///system net-define guest/isolated-network.xml
   ```

   ```bash
   virsh -c qemu:///system net-start blackice-isolated
   ```

2. Install Windows in a VM. Once it is set up, give it only a NIC on `blackice-isolated`, with no
   shared folders or passed-through devices, and assign it `10.66.0.10`.
3. In the guest, install Python 3.12, copy the `guest` folder and `Sysmon64.exe` from
   [Sysinternals](https://learn.microsoft.com/sysinternals/downloads/sysmon), then run as
   Administrator:

   ```powershell
   .\setup.ps1 -Token <long random value>
   ```

4. With the VM running and the agent started, take a snapshot named `clean`.
5. On the host:

   ```bash
   BLACKICE_AGENT_TOKEN=<same value> uv run blackice detonate sample.exe --domain <vm name>
   ```

`detonate` checks the isolation, reverts to `clean`, answers DNS and HTTP with simulated
services, runs the sample, collects events, reverts again and correlates. Binding ports 53 and
80 needs privileges, for example `sudo setcap cap_net_bind_service=+ep` on the Python
interpreter. Service requests are logged to `runs/<sha256>/services.jsonl`.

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
