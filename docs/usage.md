# Command reference

A `SAMPLE` is a file path, or the SHA-256 (or a prefix of 6 or more characters) of a stored
analysis. Results are kept in `~/.local/share/blackice`; set `BLACKICE_HOME` to move them.

| Command | Purpose |
|---|---|
| `analyze FILES...` | Analyse files or folders. `--no-ghidra`, `--no-capa`, `--no-floss`, `--json` |
| `list` | Stored samples |
| `report SAMPLE` | Technical report in Markdown, or self-contained HTML with `--html` |
| `yara SAMPLE` | Generate a YARA rule |
| `yara-test RULE FILES...` | Run a rule against files or folders |
| `sigma SAMPLE` | Generate Sigma rules |
| `stix SAMPLE` | STIX 2.1 bundle |
| `similar A B` | Similarity of two samples |
| `diff OLD NEW` | Changed, added and removed functions |
| `events SAMPLE LOG` | Attach a `.evtx`, `.xml` or `.jsonl` log and correlate |
| `detonate SAMPLE` | Run in an isolated VM, see [dynamic analysis](dynamic-analysis.md) |
| `ioctl SAMPLE` | Decode I/O control codes |
| `audit PATH` | Review C and C++ source |
| `services EXPORT.reg` | Audit Windows service configuration |
| `fuzz TARGET` | Fuzz your own natively built test program |

Commands that write text accept `--out FILE`.

## Reading results

- **Priority** (0 to 100) orders your queue. It is not a malicious or clean verdict.
- Generated YARA and Sigma rules are starting points. Test them against clean files before use.
- Imports and capabilities show what a file *can* do. Only runtime events show what it did.
