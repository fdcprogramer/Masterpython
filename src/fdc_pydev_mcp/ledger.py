"""Registro determinista de cobertura (`.fdc-pydev/coverage-ledger.json`) con huellas SHA-256."""

from __future__ import annotations

import hashlib
import json
from collections import defaultdict
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from .models import logger, utc_now_iso
from .safe_exec import git_head_sha, iter_repo_files, resolve_confined_state_dir, sha256_file


def _build_unit(
    idx: int,
    rel_dir: str,
    paths: list[Path],
    root: Path,
    prev_units_by_hash: dict[str, dict[str, Any]],
    prev_file_hashes: dict[str, str],
) -> dict[str, Any]:
    file_hashes: dict[str, str] = {}
    changed_files: list[str] = []
    total_bytes = 0
    digest = hashlib.sha256()

    for path in paths:
        rel = path.relative_to(root).as_posix()
        try:
            fsha = sha256_file(path)
            total_bytes += path.stat().st_size
        except OSError:
            continue
        file_hashes[rel] = fsha
        digest.update(f"{rel}:{fsha}\n".encode())
        if prev_file_hashes.get(rel) != fsha:
            changed_files.append(rel)

    unit_sha = digest.hexdigest()
    prev = prev_units_by_hash.get(unit_sha)
    if prev and prev.get("status") == "cubierto":
        status = "cubierto"
        note = "Sin cambios respecto a la revisión anterior cubierta."
    else:
        status = "planificado"
        note = (
            "Archivos nuevos o modificados pendientes de revisión."
            if changed_files
            else "Pendiente de revisión inicial."
        )

    return {
        "unit_id": f"u{idx:03d}",
        "directory": rel_dir,
        "files": list(file_hashes.keys()),
        "file_hashes": file_hashes,
        "changed_files": changed_files,
        "total_bytes": total_bytes,
        "unit_sha256": unit_sha,
        "status": status,
        "note": note,
    }


def _load_previous_ledger(ledger_path: Path) -> tuple[dict[str, dict[str, Any]], dict[str, str]]:
    prev_units_by_hash: dict[str, dict[str, Any]] = {}
    prev_file_hashes: dict[str, str] = {}
    if not ledger_path.is_file():
        return prev_units_by_hash, prev_file_hashes
    try:
        old = json.loads(ledger_path.read_text(encoding="utf-8"))
        for unit in old.get("units", []):
            unit_sha = unit.get("unit_sha256")
            if unit_sha:
                prev_units_by_hash[str(unit_sha)] = unit
            for f_rel, f_sha in (unit.get("file_hashes") or {}).items():
                prev_file_hashes[str(f_rel)] = str(f_sha)
    except (OSError, ValueError, TypeError) as exc:
        logger.debug("No se pudo leer el ledger previo en %s: %s", ledger_path, exc)
    return prev_units_by_hash, prev_file_hashes


def init_or_update_ledger(
    repo_root: Path,
    state_dir: str = ".fdc-pydev",
    max_files: int = 12,
    max_bytes: int = 96_000,
    scope: Sequence[str] = (),
    exclude: Sequence[str] = (),
) -> dict[str, Any]:
    """Particiona los archivos del proyecto en unidades deterministas con SHA-256."""
    root = repo_root.resolve()
    target_dir = resolve_confined_state_dir(root, state_dir)
    target_dir.mkdir(parents=True, exist_ok=True)
    ledger_path = target_dir / "coverage-ledger.json"

    unit_max_files = max(1, int(max_files))
    unit_max_bytes = max(1, int(max_bytes))
    files, symlinks = iter_repo_files(root, scope=scope, exclude=exclude, include_tests=False)
    prev_units_by_hash, prev_file_hashes = _load_previous_ledger(ledger_path)

    by_dir: dict[str, list[Path]] = defaultdict(list)
    for fpath in files:
        by_dir[fpath.parent.relative_to(root).as_posix()].append(fpath)

    units: list[dict[str, Any]] = []
    unit_idx = 0
    for rel_dir in sorted(by_dir):
        chunk: list[Path] = []
        chunk_bytes = 0
        for fpath in sorted(by_dir[rel_dir]):
            try:
                size = fpath.stat().st_size
            except OSError:
                continue
            if chunk and (len(chunk) >= unit_max_files or chunk_bytes + size > unit_max_bytes):
                unit_idx += 1
                units.append(_build_unit(unit_idx, rel_dir, chunk, root, prev_units_by_hash, prev_file_hashes))
                chunk = []
                chunk_bytes = 0
            chunk.append(fpath)
            chunk_bytes += size
        if chunk:
            unit_idx += 1
            units.append(_build_unit(unit_idx, rel_dir, chunk, root, prev_units_by_hash, prev_file_hashes))

    status_counts: dict[str, int] = defaultdict(int)
    for unit in units:
        status_counts[unit["status"]] += 1

    ledger: dict[str, Any] = {
        "schema_version": "1.0.0",
        "project_root": str(root),
        "ledger_path": str(ledger_path.relative_to(root).as_posix()),
        "git_head": git_head_sha(root),
        "updated_at": utc_now_iso(),
        "scope": list(scope) if scope else ["."],
        "exclude": list(exclude),
        "total_files": len(files),
        "total_units": len(units),
        "status_counts": dict(status_counts),
        "symlinks_skipped": symlinks,
        "units": units,
    }
    ledger_path.write_text(json.dumps(ledger, indent=2, ensure_ascii=False), encoding="utf-8")
    return ledger
