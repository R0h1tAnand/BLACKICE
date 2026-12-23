"""The function-level view of a binary, its ranking and its findings."""

from pydantic import BaseModel

from blackice.apis import BEHAVIOURS, SUSPICIOUS
from blackice.model import Evidence, EvidenceKind, Finding, Severity


class Call(BaseModel):
    site: int
    name: str
    library: str = ""


class Reference(BaseModel):
    site: int
    value: str


class Block(BaseModel):
    start: int
    end: int
    instructions: list[str]
    successors: list[int]


class Function(BaseModel):
    address: int
    name: str
    size: int
    callers: list[int] = []
    callees: list[int] = []
    api_calls: list[Call] = []
    strings: list[Reference] = []
    blocks: list[Block] = []
    decompiled: str = ""
    # Hash of mnemonics, stable across relocation.
    digest: str = ""
    mnemonics: list[str] = []
    xor_loops: list[int] = []
    score: int = 0
    reasons: list[str] = []

    @property
    def complexity(self) -> int:
        return sum(len(b.successors) for b in self.blocks) - len(self.blocks) + 2


class CodeInfo(BaseModel):
    functions: list[Function]
    entry: int = 0
    truncated: bool = False


def rank(function: Function) -> None:
    """Score how much a function deserves a reverse engineer's attention."""
    names = {c.name for c in function.api_calls}
    reasons: list[str] = []
    score = 0
    for behaviour in BEHAVIOURS:
        if not behaviour.apis & names:
            continue
        chained = behaviour.chain and all(step & names for step in behaviour.chain)
        score += 60 if chained else 5 + 5 * behaviour.base.rank
        reasons.append(f"{behaviour.title}{' (complete chain)' if chained else ''}")
    if function.xor_loops:
        score += 20
        reasons.append("XOR inside a loop, as string or payload decoding does")
    function.score = min(score, 100)
    function.reasons = reasons


def findings(info: CodeInfo) -> list[Finding]:
    out = []
    for f in info.functions:
        names = {c.name for c in f.api_calls}
        for behaviour in BEHAVIOURS:
            if behaviour.chain and all(step & names for step in behaviour.chain):
                out.append(
                    Finding(
                        id=f"code.{behaviour.key}.{f.address:x}",
                        title=f"{behaviour.title} in {f.name}",
                        severity=Severity.HIGH,
                        source="ghidra",
                        category="capability",
                        attack=list(behaviour.attack),
                        description="One function performs every step of this technique.",
                        evidence=[
                            Evidence(
                                kind=EvidenceKind.INSTRUCTION,
                                location=f"{c.site:#x}",
                                excerpt=f"call {c.name}",
                            )
                            for c in f.api_calls
                            if c.name in SUSPICIOUS
                        ],
                    )
                )
        if f.xor_loops:
            out.append(
                Finding(
                    id=f"code.xor.{f.address:x}",
                    title=f"Decoding loop in {f.name}",
                    severity=Severity.LOW,
                    source="ghidra",
                    category="obfuscation",
                    attack=["T1027"],
                    evidence=[
                        Evidence(
                            kind=EvidenceKind.INSTRUCTION,
                            location=f"{site:#x}",
                            excerpt="XOR of two different operands inside a loop",
                        )
                        for site in f.xor_loops[:10]
                    ],
                )
            )
    return out
