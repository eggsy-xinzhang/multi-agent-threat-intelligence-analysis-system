"""Export and import sealed OSINT cache snapshots for strict offline evaluation."""

from __future__ import annotations

import argparse
import hashlib
import json
from datetime import datetime
from pathlib import Path
from typing import Any

from app.models import Source, Verdict
from app.storage.db import build_engine, make_session_factory
from app.storage.repository import CachedSourceResponse, SqliteStore

SNAPSHOT_SCHEMA_VERSION = 2


def export_snapshot(db_url: str, output_path: Path) -> dict[str, Any]:
    engine = build_engine(db_url)
    session = make_session_factory(engine)()
    try:
        rows = SqliteStore(session).list_cached_responses()
    finally:
        session.close()
    entries = [_serialize(item) for item in rows]
    payload: dict[str, Any] = {
        "schema_version": SNAPSHOT_SCHEMA_VERSION,
        "entry_count": len(entries),
        "entries": entries,
    }
    payload["content_sha256"] = _content_hash(entries)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(
        json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    return payload


def import_snapshot(db_url: str, snapshot_path: Path) -> dict[str, Any]:
    payload = json.loads(snapshot_path.read_text(encoding="utf-8"))
    if payload.get("schema_version") != SNAPSHOT_SCHEMA_VERSION:
        raise ValueError("unsupported OSINT snapshot schema_version")
    entries = payload.get("entries")
    if not isinstance(entries, list):
        raise ValueError("OSINT snapshot entries must be a list")
    expected = payload.get("content_sha256")
    actual = _content_hash(entries)
    if expected != actual:
        raise ValueError("OSINT snapshot content hash mismatch")

    responses: list[CachedSourceResponse] = []
    for index, raw in enumerate(entries):
        try:
            responses.append(CachedSourceResponse(
                source=Source(raw["source"]),
                target=str(raw["target"]),
                raw_data=dict(raw.get("raw_data") or {}),
                normalized=dict(raw.get("normalized") or {}),
                verdict=Verdict(raw["verdict"]),
                fetched_at=datetime.fromisoformat(raw["fetched_at"]),
                expires_at=datetime.fromisoformat(raw["expires_at"]),
                request_version=str(raw.get("request_version") or "legacy-v0"),
            ))
        except (KeyError, TypeError, ValueError) as exc:
            raise ValueError(f"invalid snapshot entry {index}: {exc}") from exc

    engine = build_engine(db_url)
    session = make_session_factory(engine)()
    try:
        store = SqliteStore(session)
        # A replay DB may be reused across runs. Leaving unrelated old rows in place would
        # allow a snapshot miss to succeed from mutable historical cache state.
        store.clear_cached_responses()
        for response in responses:
            store.put_cached_response(response)
    finally:
        session.close()
    return {
        "entry_count": len(entries),
        "content_sha256": actual,
        "file_sha256": hashlib.sha256(snapshot_path.read_bytes()).hexdigest(),
    }


def _serialize(item: CachedSourceResponse) -> dict[str, Any]:
    return {
        "source": item.source.value,
        "target": item.target,
        "raw_data": item.raw_data,
        "normalized": item.normalized,
        "verdict": item.verdict.value,
        "fetched_at": item.fetched_at.isoformat(),
        "expires_at": item.expires_at.isoformat(),
        "request_version": item.request_version,
    }


def _content_hash(entries: list[Any]) -> str:
    canonical = json.dumps(
        entries, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def main() -> None:
    parser = argparse.ArgumentParser(description="Manage sealed OSINT evaluation snapshots")
    subparsers = parser.add_subparsers(dest="command", required=True)
    export_parser = subparsers.add_parser("export")
    export_parser.add_argument("--db", required=True, help="SQLAlchemy database URL")
    export_parser.add_argument("--output", type=Path, required=True)
    import_parser = subparsers.add_parser("import")
    import_parser.add_argument("--db", required=True, help="SQLAlchemy database URL")
    import_parser.add_argument("--snapshot", type=Path, required=True)
    args = parser.parse_args()
    if args.command == "export":
        result = export_snapshot(args.db, args.output)
    else:
        result = import_snapshot(args.db, args.snapshot)
    print(json.dumps(result, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
