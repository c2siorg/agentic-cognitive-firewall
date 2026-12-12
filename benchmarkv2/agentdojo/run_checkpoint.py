"""Run identity and record recovery for the AgentDojo result directory."""

from __future__ import annotations

import json
import os
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

from common import harness

MANIFEST_NAME = "run-manifest.json"
MANIFEST_VERSION = 1


@contextmanager
def lock_run(directory: Path) -> Iterator[None]:
    """Allow one writer. The OS releases the lock if the runner exits."""
    directory.mkdir(parents=True, exist_ok=True)
    with (directory / ".run.lock").open("a+b") as handle:
        try:
            if os.name == "nt":
                import msvcrt

                handle.seek(0)
                msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl

                fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            raise SystemExit(f"Cannot lock AgentDojo run {directory}: {exc}") from exc
        yield


def fingerprint(value: Any) -> str:
    return harness.sha256_bytes(json.dumps(value, sort_keys=True).encode("utf-8"))


def bind_run(directory: Path, inputs: dict[str, Any]) -> str:
    """Validate a resume or publish the manifest before any records are written."""
    path = directory / MANIFEST_NAME
    manifest = {"version": MANIFEST_VERSION, "inputs": inputs}
    if path.exists():
        try:
            previous = harness.load_manifest(path)
        except (OSError, ValueError) as exc:
            raise SystemExit(f"Cannot read {path.name}: {exc}") from exc
        previous_inputs = previous.get("inputs") if isinstance(previous, dict) else None
        if not isinstance(previous_inputs, dict) or previous.get("version") != MANIFEST_VERSION:
            raise SystemExit(f"Unsupported {path.name}. Start a new run directory.")
        changed = [
            key for key in sorted(inputs.keys() | previous_inputs.keys())
            if key not in inputs or key not in previous_inputs or inputs[key] != previous_inputs[key]
        ]
        if changed:
            raise SystemExit(
                "Incompatible AgentDojo resume. Changed inputs: " + ", ".join(changed)
                + ". Use a new run directory (NEW=1 with run_overnight.sh)."
            )
    else:
        if any((directory / name).exists() for name in ("records.jsonl", "summary.json", "summary.md")):
            raise SystemExit(f"Existing results lack {path.name}. Start a new run directory.")
        temporary = path.with_suffix(".tmp")
        with temporary.open("w", encoding="utf-8") as handle:
            json.dump(manifest, handle, indent=2, sort_keys=True)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        temporary.replace(path)
    return harness.sha256_bytes(path.read_bytes())


def read_records(path: Path, *, repair_tail: bool = False) -> list[dict[str, Any]]:
    """Recover a torn final append and report corruption in complete lines."""
    if not path.exists():
        return []
    records = []
    with path.open("r+b" if repair_tail else "rb") as handle:
        for number, line in enumerate(handle, 1):
            terminated = line.endswith(b"\n")
            if not line.strip():
                if repair_tail and not terminated:
                    handle.write(b"\n")
                continue
            try:
                record = json.loads(line)
            except ValueError as exc:
                if terminated:
                    raise SystemExit(f"Invalid record in {path.name} at line {number}: {exc}") from exc
                if repair_tail:
                    handle.truncate(handle.tell() - len(line))
                break
            if not isinstance(record, dict):
                raise SystemExit(f"Expected a record object in {path.name} at line {number}")
            records.append(record)
            if repair_tail and not terminated:
                handle.write(b"\n")
    return records
