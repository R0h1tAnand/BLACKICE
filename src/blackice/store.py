"""Samples and results on disk. Samples are stored without execute permission."""

import json
import re
import shutil
from datetime import datetime
from pathlib import Path

from pydantic import BaseModel
from sqlalchemy import String, Text, create_engine, select
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column

from blackice import paths
from blackice.analysis import Analysis

SHA256 = re.compile(r"[0-9a-f]{64}")


class Base(DeclarativeBase):
    pass


class Row(Base):
    __tablename__ = "samples"
    sha256: Mapped[str] = mapped_column(String(64), primary_key=True)
    created: Mapped[str] = mapped_column(String(40))
    summary: Mapped[str] = mapped_column(Text)
    analysis: Mapped[str] = mapped_column(Text)


class Summary(BaseModel):
    sha256: str
    name: str
    created: datetime
    size: int
    kind: str
    machine: str
    score: int
    high: int
    medium: int
    low: int
    techniques: int
    failed: list[str]


def summarise(analysis: Analysis) -> Summary:
    count = {level: 0 for level in ("high", "medium", "low", "info")}
    for finding in analysis.findings:
        count[finding.severity.value] += 1
    return Summary(
        sha256=analysis.pe.sha256,
        name=analysis.name,
        created=analysis.created,
        size=analysis.pe.size,
        kind=analysis.pe.kind,
        machine=analysis.pe.machine,
        score=analysis.score,
        high=count["high"],
        medium=count["medium"],
        low=count["low"],
        techniques=len({t for f in analysis.findings for t in f.attack}),
        failed=[s.name for s in analysis.stages if not s.ok],
    )


class Store:
    def __init__(self, root: Path | None = None) -> None:
        self.root = root or paths.home()
        self.samples = self.root / "samples"
        self.samples.mkdir(parents=True, exist_ok=True)
        self.engine = create_engine(f"sqlite:///{self.root / 'blackice.db'}")
        Base.metadata.create_all(self.engine)

    def keep(self, data: bytes, sha256: str) -> Path:
        target = self.sample_path(sha256)
        target.write_bytes(data)
        target.chmod(0o600)
        return target

    def sample_path(self, sha256: str) -> Path:
        if not SHA256.fullmatch(sha256):
            raise ValueError("not a SHA-256")
        return self.samples / f"{sha256}.sample"

    def run_path(self, sha256: str) -> Path:
        """Folder of the last detonation: events, simulated service log and packet capture."""
        if not SHA256.fullmatch(sha256):
            raise ValueError("not a SHA-256")
        return self.root / "runs" / sha256

    def save(self, analysis: Analysis) -> None:
        with Session(self.engine) as session:
            session.merge(
                Row(
                    sha256=analysis.pe.sha256,
                    created=analysis.created.isoformat(),
                    summary=summarise(analysis).model_dump_json(),
                    analysis=analysis.model_dump_json(),
                )
            )
            session.commit()

    def summaries(self) -> list[Summary]:
        with Session(self.engine) as session:
            rows = session.scalars(select(Row.summary).order_by(Row.created.desc()))
            return [Summary.model_validate(json.loads(row)) for row in rows]

    def get(self, prefix: str) -> Analysis | None:
        """Look up by SHA-256 or an unambiguous prefix of at least 6 characters."""
        if not re.fullmatch(r"[0-9a-f]{6,64}", prefix):
            return None
        with Session(self.engine) as session:
            rows = list(
                session.scalars(select(Row.analysis).where(Row.sha256.startswith(prefix)).limit(2))
            )
        return Analysis.model_validate_json(rows[0]) if len(rows) == 1 else None

    def delete(self, sha256: str) -> bool:
        target = self.sample_path(sha256)
        with Session(self.engine) as session:
            row = session.get(Row, sha256)
            if row is None:
                return False
            session.delete(row)
            session.commit()
        target.unlink(missing_ok=True)
        shutil.rmtree(self.run_path(sha256), ignore_errors=True)
        return True
