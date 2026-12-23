"""How alike two analysed samples are, and why."""

from pydantic import BaseModel

from blackice.analysis import Analysis

WEIGHTS = {"functions": 0.35, "imports": 0.2, "strings": 0.25, "techniques": 0.2}


class Similarity(BaseModel):
    score: float
    parts: dict[str, float]
    shared: dict[str, list[str]]
    same_imphash: bool
    same_rich_header: bool


def features(a: Analysis) -> dict[str, set[str]]:
    return {
        # Tiny stubs are identical everywhere and say nothing.
        "functions": {f.digest for f in a.code.functions if len(f.mnemonics) >= 12}
        if a.code
        else set(),
        "imports": {f"{i.dll.lower()}!{i.name}" for i in a.pe.imports},
        "strings": {s.value for s in a.strings if len(s.value) >= 8},
        "techniques": {t for f in a.findings for t in f.attack},
    }


def compare(a: Analysis, b: Analysis) -> Similarity:
    left, right = features(a), features(b)
    parts, shared = {}, {}
    total = weight = 0.0
    for name, share in WEIGHTS.items():
        union = left[name] | right[name]
        if not union:
            continue
        common = left[name] & right[name]
        parts[name] = round(len(common) / len(union), 3)
        shared[name] = sorted(common)[:50]
        total += share * parts[name]
        weight += share
    return Similarity(
        score=round(total / weight, 3) if weight else 0.0,
        parts=parts,
        shared=shared,
        same_imphash=bool(a.pe.imphash) and a.pe.imphash == b.pe.imphash,
        same_rich_header=bool(a.pe.rich_hash) and a.pe.rich_hash == b.pe.rich_hash,
    )
