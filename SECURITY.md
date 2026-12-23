# Security policy

BLACKICE reads hostile files. A crafted sample or event log that executes code, writes outside
the data folder, reaches the network or injects content into a report or the dashboard is a
vulnerability.

Report it through GitHub's private vulnerability reporting on this repository, not in a public
issue. Include the version, the steps and a harmless reproducer. Do not attach live malware.

The API and dashboard have no login and are meant to listen on 127.0.0.1 only. Run analysis of
untrusted files in a VM or container: the PE, capa, FLOSS and Ghidra parsers all process
attacker-controlled input.
