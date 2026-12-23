# Vulnerability research

## Drivers

Analysing a `.sys` file adds an IOCTL inventory and checks for physical memory mapping,
cross-process access, `METHOD_NEITHER` handlers and devices created without a security
descriptor. Codes are recovered from comparisons in the dispatch code, so jump-table switches
can hide some.

## Services

```bash
reg export HKLM\SYSTEM\CurrentControlSet\Services services.reg
```

```bash
uv run blackice services services.reg
```

## Source review

`blackice audit src/` flags unbounded copies, non-literal format strings, run-time command
strings, allocation arithmetic and raw user pointers. It is a pattern search: each hit is a line
to read.

## Fuzzing

`targets/ioctl_parser.c` is a deliberately vulnerable stand-in for an IOCTL dispatcher.

```bash
gcc -g -fsanitize=address,undefined -o ioctl_parser targets/ioctl_parser.c
```

```bash
uv run blackice fuzz ioctl_parser --seconds 60
```

Crashes are deduplicated by sanitizer signature and minimised. The fuzzer refuses Windows
executables.

## Patch diffing

Analyse both builds, then `uv run blackice diff old.sys new.sys`, or use Compare in the
dashboard. Changes that add checks are listed first.
