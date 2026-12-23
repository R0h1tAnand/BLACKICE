from blackice.bindiff import compare
from blackice.code import Call, CodeInfo, Function, findings, rank


def function(address: int, mnemonics: str, *calls: str, name: str = "") -> Function:
    words = mnemonics.split()
    return Function(
        address=address,
        name=name or f"FUN_{address:x}",
        size=len(words),
        mnemonics=words,
        digest=mnemonics,
        api_calls=[Call(site=address + i, name=c) for i, c in enumerate(calls)],
    )


def test_injection_chain_is_attributed_to_one_function() -> None:
    f = function(0x1000, "CALL", "VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread")
    rank(f)
    assert f.score >= 60
    (finding,) = findings(CodeInfo(functions=[f]))
    assert finding.evidence[0].location == "0x1000"


def test_diff_reports_an_added_check() -> None:
    old = function(0x1000, "MOV MOV CALL RET", "memcpy", name="handler")
    new = function(0x2000, "MOV CMP JA MOV CALL RET", "memcpy", "ProbeForRead", name="handler")
    same = function(0x3000, "PUSH POP RET")
    result = compare(CodeInfo(functions=[old, same]), CodeInfo(functions=[new, same]))
    assert result.unchanged == 1
    (match,) = result.changed
    assert "now calls ProbeForRead" in match.security
