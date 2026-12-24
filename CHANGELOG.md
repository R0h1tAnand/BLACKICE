# Changelog

## Unreleased

- Self-contained HTML report.
- API call tracer for the guest. Each call names the function in the sample that made it.
- Packet capture and a view of simulated service requests for each detonation.
- `guest/lab.sh` builds the isolated Windows guest.
- Fixed after the first runs on real Windows: the guest always gets its fixed address, its clock
  follows the host, times are all in UTC, and the tracer is no longer taken for the sample.
- The API tracer no longer misses calls from threads that start while another is being stepped.

## 0.1.0

- PE, string, capa, FLOSS and Ghidra analysis with evidence-linked findings.
- ATT&CK mapping, IOCs, YARA and Sigma generation, STIX export, similarity, diff and reports.
- Event log import, correlation, libvirt detonation and guest agent.
- Driver, service, source review and fuzzing tools.
- Command line, local API and web dashboard.
