"""A small mutational fuzzer for your own test programs, built natively with sanitizers.

It never runs Windows binaries: analysed samples must not be executed on this host.
"""

import hashlib
import random
import re
import subprocess
import time
from collections.abc import Callable
from pathlib import Path

from pydantic import BaseModel

INTERESTING = (b"\x00", b"\xff", b"\x7f", b"\x80", b"\xff\xff\xff\xff", b"%s%n", b"A" * 64)


class Crash(BaseModel):
    signature: str
    reason: str
    input_path: str
    size: int


class Result(BaseModel):
    executions: int
    seconds: float
    crashes: list[Crash]


def mutate(data: bytes, rng: random.Random, limit: int = 4096) -> bytes:
    out = bytearray(data or b"\x00")
    for _ in range(rng.randint(1, 6)):
        where = rng.randrange(len(out) + 1)
        choice = rng.randrange(5)
        if choice == 0 and out:
            out[where % len(out)] ^= 1 << rng.randrange(8)
        elif choice == 1:
            out[where:where] = rng.choice(INTERESTING)
        elif choice == 2:
            piece = rng.choice(INTERESTING)
            out[where : where + len(piece)] = piece
        elif choice == 3 and len(out) > 1:
            del out[where : where + rng.randint(1, 8)]
        else:
            out[where:where] = out[: rng.randint(1, 32)]
    return bytes(out[:limit])


def signature(returncode: int, stderr: str) -> tuple[str, str] | None:
    """A stable identity for a crash, or None for a normal exit."""
    if match := re.search(r"ERROR: AddressSanitizer: (\S+)", stderr):
        frames = re.findall(r"#\d+ 0x[0-9a-f]+ in (\S+)", stderr)[:3]
        reason = f"{match[1]} in {' < '.join(frames) or 'unknown'}"
    elif "runtime error:" in stderr:
        reason = stderr.split("runtime error:", 1)[1].splitlines()[0].strip()
    elif returncode < 0:
        reason = f"killed by signal {-returncode}"
    else:
        return None
    return hashlib.sha1(reason.encode()).hexdigest()[:12], reason


def _execute(target: Path, data: bytes, timeout: float) -> tuple[str, str] | None:
    try:
        done = subprocess.run(
            [str(target)], input=data, capture_output=True, timeout=timeout, check=False
        )
    except subprocess.TimeoutExpired:
        return "hang", "did not finish in time"
    return signature(done.returncode, done.stderr.decode(errors="replace"))


def minimise(target: Path, data: bytes, key: str, timeout: float) -> bytes:
    step = max(len(data) // 2, 1)
    attempts = 0
    while step and attempts < 500:
        position = 0
        while position < len(data) and attempts < 500:
            trial = data[:position] + data[position + step :]
            attempts += 1
            found = _execute(target, trial, timeout)
            if found and found[0] == key:
                data = trial
            else:
                position += step
        step //= 2
    return data


def fuzz(
    target: Path,
    output: Path,
    seeds: list[bytes] | None = None,
    seconds: float = 30,
    seed: int = 0,
    timeout: float = 2,
    say: Callable[[str], None] = lambda _: None,
) -> Result:
    target = target.resolve()
    with target.open("rb") as handle:
        magic = handle.read(4)
    if magic[:2] == b"MZ":
        raise ValueError("refusing to execute a Windows binary on this host")
    output.mkdir(parents=True, exist_ok=True)
    rng = random.Random(seed)
    corpus = list(seeds or [b"seed"])
    crashes: dict[str, Crash] = {}
    started = time.monotonic()
    executions = 0
    while time.monotonic() - started < seconds:
        data = mutate(rng.choice(corpus), rng)
        executions += 1
        found = _execute(target, data, timeout)
        if found is None:
            # Without coverage feedback, keep a slow random walk away from the seeds.
            if rng.random() < 0.02 and len(corpus) < 256:
                corpus.append(data)
            continue
        key, reason = found
        if key in crashes:
            continue
        small = data if key == "hang" else minimise(target, data, key, timeout)
        path = output / f"{key}.bin"
        path.write_bytes(small)
        crashes[key] = Crash(signature=key, reason=reason, input_path=str(path), size=len(small))
        say(f"crash {key}: {reason}")
    return Result(
        executions=executions,
        seconds=round(time.monotonic() - started, 1),
        crashes=list(crashes.values()),
    )
