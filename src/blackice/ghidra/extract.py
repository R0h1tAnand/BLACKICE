"""Run headless Ghidra over one binary and write CodeInfo JSON.

Executed as `python -m blackice.ghidra.extract <binary> <output.json>` so the JVM lives and
dies with one analysis.
"""

import hashlib
import sys
import tempfile
from pathlib import Path
from typing import Any

import pyghidra

from blackice import paths
from blackice.code import Block, Call, CodeInfo, Function, Reference, rank

MAX_FUNCTIONS = 3000
# Decompilation is the slow step, so only the most interesting functions get it.
MAX_DECOMPILED = 400


def _offset(address: Any) -> int:
    return int(address.getOffset())


def _external(function: Any) -> tuple[str, str] | None:
    """(name, library) if this function is an import or a thunk to one."""
    if function.isThunk():
        function = function.getThunkedFunction(True)
    if not function.isExternal():
        return None
    location = function.getExternalLocation()
    return str(function.getName()), str(location.getLibraryName()) if location else ""


def extract(binary: Path) -> CodeInfo:
    pyghidra.start(install_dir=paths.ghidra_dir())
    from ghidra.app.decompiler import DecompInterface
    from ghidra.program.model.block import BasicBlockModel
    from ghidra.util.task import ConsoleTaskMonitor

    with (
        tempfile.TemporaryDirectory() as project,
        pyghidra.open_program(binary, project_location=project) as flat,
    ):
        program = flat.getCurrentProgram()
        monitor = ConsoleTaskMonitor()
        listing = program.getListing()
        manager = program.getFunctionManager()
        references = program.getReferenceManager()
        model = BasicBlockModel(program)

        real = [f for f in manager.getFunctions(True) if not f.isThunk() and not f.isExternal()]
        functions: list[Function] = []
        handles: dict[int, Any] = {}
        for handle in real[:MAX_FUNCTIONS]:
            body = handle.getBody()
            entry = _offset(handle.getEntryPoint())
            result = Function(
                address=entry, name=str(handle.getName()), size=body.getNumAddresses()
            )
            handles[entry] = handle

            mnemonics: list[str] = []
            callees: set[int] = set()
            back_edges: list[tuple[int, int]] = []
            xors: list[int] = []
            for instruction in listing.getInstructions(body, True):
                site = _offset(instruction.getAddress())
                mnemonic = str(instruction.getMnemonicString())
                mnemonics.append(mnemonic)
                if mnemonic == "XOR" and str(instruction.getDefaultOperandRepresentation(0)) != str(
                    instruction.getDefaultOperandRepresentation(1)
                ):
                    xors.append(site)
                flow = instruction.getFlowType()
                if flow.isJump():
                    for target in instruction.getFlows():
                        if body.contains(target) and _offset(target) <= site:
                            back_edges.append((_offset(target), site))
                for ref in references.getReferencesFrom(instruction.getAddress()):
                    target = ref.getToAddress()
                    callee = manager.getFunctionAt(target)
                    if callee is None and target.isMemoryAddress():
                        # Indirect calls go through an IAT slot that references the import.
                        for onward in references.getReferencesFrom(target):
                            callee = manager.getFunctionAt(onward.getToAddress())
                            if callee is not None:
                                break
                    if callee is not None and (flow.isCall() or flow.isJump()):
                        if external := _external(callee):
                            result.api_calls.append(
                                Call(site=site, name=external[0], library=external[1])
                            )
                        else:
                            callees.add(_offset(callee.getEntryPoint()))
                        continue
                    data = listing.getDefinedDataAt(target) if target.isMemoryAddress() else None
                    if data is not None and data.hasStringValue():
                        result.strings.append(Reference(site=site, value=str(data.getValue())))
            result.callees = sorted(callees - {entry})
            result.api_calls = list({(c.site, c.name): c for c in result.api_calls}.values())
            result.strings = list({(r.site, r.value): r for r in result.strings}.values())
            result.xor_loops = [
                x for x in xors if any(start <= x <= end for start, end in back_edges)
            ]
            result.mnemonics = mnemonics[:4000]
            result.digest = hashlib.sha1(" ".join(mnemonics).encode()).hexdigest()

            blocks = model.getCodeBlocksContaining(body, monitor)
            while blocks.hasNext() and len(result.blocks) < 400:
                block = blocks.next()
                successors = []
                edges = block.getDestinations(monitor)
                while edges.hasNext():
                    edge = edges.next()
                    target = edge.getDestinationAddress()
                    if not edge.getFlowType().isCall() and body.contains(target):
                        successors.append(_offset(target))
                result.blocks.append(
                    Block(
                        start=_offset(block.getMinAddress()),
                        end=_offset(block.getMaxAddress()),
                        instructions=[
                            f"{_offset(i.getAddress()):x}  {i}"
                            for i in listing.getInstructions(block, True)
                        ][:200],
                        successors=successors,
                    )
                )
            functions.append(result)

        by_address = {f.address: f for f in functions}
        for f in functions:
            for callee in f.callees:
                if callee in by_address:
                    by_address[callee].callers.append(f.address)
            rank(f)

        decompiler = DecompInterface()
        decompiler.openProgram(program)
        for f in sorted(functions, key=lambda f: (-f.score, f.address))[:MAX_DECOMPILED]:
            done = decompiler.decompileFunction(handles[f.address], 30, monitor)
            if done.decompileCompleted():
                f.decompiled = str(done.getDecompiledFunction().getC())
        decompiler.dispose()

        entries = program.getSymbolTable().getExternalEntryPointIterator()
        entry = next((_offset(a) for a in entries if _offset(a) in by_address), 0)
        return CodeInfo(functions=functions, entry=entry, truncated=len(real) > MAX_FUNCTIONS)


def main() -> None:
    binary, output = Path(sys.argv[1]), Path(sys.argv[2])
    output.write_text(extract(binary).model_dump_json())


if __name__ == "__main__":
    main()
