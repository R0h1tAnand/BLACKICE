"""The evidence-first data model shared by every analysis module."""

from enum import StrEnum

from pydantic import BaseModel, Field, field_validator


class Severity(StrEnum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"

    @property
    def rank(self) -> int:
        return list(Severity).index(self)


class EvidenceKind(StrEnum):
    HEADER = "header"
    SECTION = "section"
    IMPORT = "import"
    EXPORT = "export"
    RESOURCE = "resource"
    BYTES = "bytes"
    STRING = "string"
    FUNCTION = "function"
    INSTRUCTION = "instruction"
    CAPABILITY = "capability"
    EVENT = "event"
    SOURCE = "source"


class Evidence(BaseModel):
    """One checkable fact. `location` says where to look, `excerpt` what is there."""

    kind: EvidenceKind
    location: str = Field(min_length=1)
    excerpt: str = Field(min_length=1)


class Finding(BaseModel):
    id: str
    title: str
    severity: Severity
    source: str
    description: str = ""
    category: str = ""
    attack: list[str] = []
    evidence: list[Evidence]

    @field_validator("evidence")
    @classmethod
    def _needs_evidence(cls, value: list[Evidence]) -> list[Evidence]:
        if not value:
            raise ValueError("a finding needs at least one piece of evidence")
        return value
