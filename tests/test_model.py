import pytest
from pydantic import ValidationError

from blackice.model import Evidence, EvidenceKind, Finding, Severity


def test_finding_without_evidence_is_rejected() -> None:
    with pytest.raises(ValidationError):
        Finding(id="x", title="x", severity=Severity.LOW, source="test", evidence=[])


def test_severity_order() -> None:
    assert Severity.HIGH.rank > Severity.MEDIUM.rank > Severity.INFO.rank
    Evidence(kind=EvidenceKind.STRING, location="0x10", excerpt="a")
