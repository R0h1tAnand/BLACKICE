"""Match functions across two builds of a binary and report what changed."""

import difflib

from pydantic import BaseModel

from blackice.code import CodeInfo, Function

THRESHOLD = 0.55


class Match(BaseModel):
    old: int
    new: int
    name: str
    similarity: float
    added_calls: list[str] = []
    removed_calls: list[str] = []
    patch: str = ""
    security: list[str] = []


class Diff(BaseModel):
    similarity: float
    unchanged: int
    changed: list[Match]
    added: list[str]
    removed: list[str]


# Calls whose appearance in a new build usually means a check was added.
CHECKS = (  # noqa: SIM905
    "probeforread probeforwrite ntstatus seaccesscheck impersonate revert checkmembership "
    "strncpy strncat strcpy_s memcpy_s snprintf rtlstringcb rtlulongadd rtlsizetmult "
    "exgetpreviousmode mmisaddressvalid getfinalpathnamebyhandle"
).split()


def grams(function: Function) -> set[tuple[str, ...]]:
    m = function.mnemonics
    return {tuple(m[i : i + 3]) for i in range(max(len(m) - 2, 1))} if m else set()


def similarity(a: Function, b: Function) -> float:
    if a.digest == b.digest:
        return 1.0
    left, right = grams(a), grams(b)
    shape = len(left & right) / len(left | right) if left or right else 0.0
    api_a = {c.name for c in a.api_calls} | {s.value for s in a.strings}
    api_b = {c.name for c in b.api_calls} | {s.value for s in b.strings}
    if not api_a and not api_b:
        return shape
    return 0.6 * shape + 0.4 * len(api_a & api_b) / len(api_a | api_b)


def _match(old: list[Function], new: list[Function]) -> list[tuple[Function, Function, float]]:
    pairs: list[tuple[Function, Function, float]] = []
    left = {f.address: f for f in old}
    right = {f.address: f for f in new}

    def take(a: Function, b: Function, score: float) -> None:
        pairs.append((a, b, score))
        del left[a.address], right[b.address]

    # Exact code first, then meaningful names, then the closest remaining shape.
    by_digest: dict[str, list[Function]] = {}
    for f in right.values():
        by_digest.setdefault(f.digest, []).append(f)
    for f in list(left.values()):
        if candidates := by_digest.get(f.digest):
            same_name = next((c for c in candidates if c.name == f.name), candidates[0])
            candidates.remove(same_name)
            take(f, same_name, 1.0)
    names = {f.name: f for f in right.values() if not f.name.startswith("FUN_")}
    for f in list(left.values()):
        if (other := names.get(f.name)) and other.address in right:
            take(f, other, similarity(f, other))
    scored = sorted(
        ((similarity(a, b), a.address, b.address) for a in left.values() for b in right.values()),
        reverse=True,
    )
    for score, a, b in scored:
        if score < THRESHOLD:
            break
        if a in left and b in right:
            take(left[a], right[b], score)
    return pairs


def compare(old: CodeInfo, new: CodeInfo) -> Diff:
    pairs = _match(old.functions, new.functions)
    changed = []
    for a, b, score in pairs:
        if a.digest == b.digest:
            continue
        calls_a = {c.name for c in a.api_calls}
        calls_b = {c.name for c in b.api_calls}
        added = sorted(calls_b - calls_a)
        security = [f"now calls {n}" for n in added if any(c in n.lower() for c in CHECKS)]
        if len(b.blocks) > len(a.blocks):
            security.append(f"{len(b.blocks) - len(a.blocks)} more basic blocks, possibly checks")
        changed.append(
            Match(
                old=a.address,
                new=b.address,
                name=b.name,
                similarity=round(score, 3),
                added_calls=added,
                removed_calls=sorted(calls_a - calls_b),
                patch="\n".join(
                    difflib.unified_diff(
                        a.decompiled.splitlines(),
                        b.decompiled.splitlines(),
                        "old",
                        "new",
                        lineterm="",
                    )
                ),
                security=security,
            )
        )
    matched_old = {a.address for a, _, _ in pairs}
    matched_new = {b.address for _, b, _ in pairs}
    total = max(len(old.functions), len(new.functions), 1)
    return Diff(
        similarity=round(sum(s for _, _, s in pairs) / total, 3),
        unchanged=len(pairs) - len(changed),
        changed=sorted(changed, key=lambda m: (-len(m.security), m.similarity)),
        added=[f"{f.name} @ {f.address:#x}" for f in new.functions if f.address not in matched_new],
        removed=[
            f"{f.name} @ {f.address:#x}" for f in old.functions if f.address not in matched_old
        ],
    )
