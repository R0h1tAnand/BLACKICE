"""The technical report, as Markdown or self-contained HTML."""

import re
from pathlib import Path

from jinja2 import Environment

from blackice.analysis import Analysis
from blackice.code import Function
from blackice.intel.attack import techniques

MARKDOWN = """\
# Analysis of {{ a.name | cell }}

| | |
|---|---|
| SHA-256 | `{{ a.pe.sha256 }}` |
| MD5 | `{{ a.pe.md5 }}` |
| Imphash | `{{ a.pe.imphash }}` |
| Type | {{ a.pe.kind }}, {{ a.pe.machine }}, {{ a.pe.subsystem }} |
| Size | {{ a.pe.size }} bytes |
| Compile time (header) | {{ a.pe.timestamp }} |
| Signature present | {{ "yes, not verified" if a.pe.signed else "no" }} |
| Analysed | {{ a.created.strftime("%Y-%m-%d %H:%M UTC") }} |

## Stages

{% for s in a.stages %}- {{ s.name }}: {{ "ok" if s.ok else "FAILED" }} {{ s.detail | cell }}
{% endfor %}
## Findings
{% for f in a.findings %}
### [{{ f.severity.value | upper }}] {{ f.title | cell }}

{% if f.description %}{{ f.description | cell }}

{% endif %}Source: {{ f.source }}{% if f.attack %}. ATT&CK: {{ f.attack | join(", ") }}{% endif %}

{% for e in f.evidence[:12] %}- `{{ e.location | cell }}` {{ e.kind.value }}: `{{ e.excerpt | cell }}`
{% endfor %}{% if f.evidence | length > 12 %}- {{ f.evidence | length - 12 }} more
{% endif %}{% endfor %}
## ATT&CK techniques

| ID | Technique | Tactics |
|---|---|---|
{% for t in attack %}| {{ t.id }} | {{ t.name }} | {{ t.tactics | join(", ") }} |
{% endfor %}
## Indicators

| Type | Value | Location |
|---|---|---|
{% for i in a.iocs %}| {{ i.kind }} | `{{ i.value | cell }}` | {{ i.location }} |
{% endfor %}
## Sections

| Name | Address | Permissions | Entropy |
|---|---|---|---|
{% for s in a.pe.sections %}| `{{ s.name | cell }}` | {{ "%#x" % s.address }} | {{ s.permissions }} | {{ s.entropy }} |
{% endfor %}
{% if top %}## Functions to read first

{% for f in top %}### {{ f.name | cell }} at {{ "%#x" % f.address }}

{{ f.reasons | join("; ") }}

```c
{{ f.decompiled | fence }}
```

{% endfor %}{% endif %}"""


def _cell(value: object) -> str:
    """Neutralise Markdown and HTML coming from the sample."""
    text = re.sub(r"[\r\n\t]+", " ", str(value))
    return text.replace("`", "'").replace("|", "\\|").replace("<", "&lt;").replace(">", "&gt;")


def _top(analysis: Analysis) -> list[Function]:
    functions = analysis.code.functions if analysis.code else []
    return sorted((f for f in functions if f.score), key=lambda f: -f.score)[:5]


def html(analysis: Analysis) -> str:
    """One file with no scripts or remote content. Everything from the sample is escaped."""
    template = (Path(__file__).parent / "templates" / "report.html").read_text(encoding="utf-8")
    severities = [f.severity.value for f in analysis.findings]
    return (
        Environment(autoescape=True)
        .from_string(template)
        .render(
            a=analysis,
            attack=techniques(analysis.findings),
            top=_top(analysis),
            counts={level: severities.count(level) for level in ("high", "medium", "low")},
        )
    )


def markdown(analysis: Analysis) -> str:
    environment = Environment(autoescape=False, keep_trailing_newline=True)
    environment.filters["cell"] = _cell
    environment.filters["fence"] = lambda v: str(v).replace("```", "'''").strip()
    return environment.from_string(MARKDOWN).render(
        a=analysis, attack=techniques(analysis.findings), top=_top(analysis)
    )
