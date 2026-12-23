"""STIX 2.1 export."""

from datetime import datetime

import stix2

from blackice.analysis import Analysis
from blackice.intel.attack import techniques

PATTERNS = {
    "url": "[url:value = '{}']",
    "domain": "[domain-name:value = '{}']",
    "ipv4": "[ipv4-addr:value = '{}']",
    "email": "[email-addr:value = '{}']",
    "registry": "[windows-registry-key:key = '{}']",
}


def _escape(value: str) -> str:
    return value.replace("\\", "\\\\").replace("'", "\\'")


def bundle(analysis: Analysis) -> str:
    when: datetime = analysis.created
    sample = stix2.File(
        name=analysis.name,
        size=analysis.pe.size,
        hashes={
            "MD5": analysis.pe.md5,
            "SHA-1": analysis.pe.sha1,
            "SHA-256": analysis.pe.sha256,
        },
    )
    file_indicator = stix2.Indicator(
        name=f"SHA-256 of {analysis.name}",
        pattern=f"[file:hashes.'SHA-256' = '{analysis.pe.sha256}']",
        pattern_type="stix",
        valid_from=when,
    )
    objects: list[object] = [sample, file_indicator]
    for ioc in analysis.iocs:
        if template := PATTERNS.get(ioc.kind):
            objects.append(
                stix2.Indicator(
                    name=f"{ioc.kind}: {ioc.value}",
                    description=f"Found at {ioc.location} ({ioc.origin} analysis)",
                    pattern=template.format(_escape(ioc.value)),
                    pattern_type="stix",
                    valid_from=when,
                )
            )
    for technique in techniques(analysis.findings):
        pattern = stix2.AttackPattern(
            name=technique.name,
            external_references=[{"source_name": "mitre-attack", "external_id": technique.id}],
        )
        objects += [pattern, stix2.Relationship(file_indicator, "indicates", pattern)]
    report = stix2.Report(
        name=f"BLACKICE analysis of {analysis.name}",
        report_types=["malware"],
        published=when,
        object_refs=[o.id for o in objects],  # type: ignore[attr-defined]
    )
    text: str = stix2.Bundle(objects=[*objects, report]).serialize(pretty=True)
    return text
