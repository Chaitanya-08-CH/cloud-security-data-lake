"""Bronze layer: load raw CloudTrail .json.gz files into partitioned Parquet.

- Incremental: a manifest remembers every file by content hash, so re-runs skip work.
- Schema contract: every record is flattened into one fixed Arrow schema.
- Bad files are quarantined with the reason, never silently dropped.
"""
from __future__ import annotations

import gzip
import hashlib
import json
import shutil
import uuid
from datetime import UTC, datetime
from pathlib import Path

import pyarrow as pa
import pyarrow.dataset as ds

BRONZE_SCHEMA = pa.schema([
    ("event_id", pa.string()), ("event_time", pa.timestamp("s", tz="UTC")), ("event_date", pa.string()),
    ("event_source", pa.string()), ("event_name", pa.string()), ("aws_region", pa.string()),
    ("source_ip", pa.string()), ("user_agent", pa.string()), ("read_only", pa.bool_()),
    ("event_type", pa.string()), ("account_id", pa.string()), ("identity_type", pa.string()),
    ("principal_id", pa.string()), ("identity_arn", pa.string()), ("actor", pa.string()),
    ("error_code", pa.string()), ("error_message", pa.string()), ("request_parameters", pa.string()),
    ("response_elements", pa.string()), ("additional_event_data", pa.string()),
    ("source_file", pa.string()), ("ingested_at", pa.timestamp("s", tz="UTC")),
])
REQUIRED = ("eventID", "eventTime", "eventSource", "eventName", "recipientAccountId", "userIdentity")


def _actor(identity: dict) -> str:
    if identity.get("type") == "Root":
        return "root"
    if identity.get("userName"):
        return identity["userName"]
    issuer = (identity.get("sessionContext") or {}).get("sessionIssuer") or {}
    return issuer.get("userName") or identity.get("principalId") or "unknown"


def _js(v):
    return None if v is None else json.dumps(v, sort_keys=True)


def flatten(rec: dict, source_file: str, now: datetime) -> dict:
    missing = [k for k in REQUIRED if k not in rec]
    if missing:
        raise ValueError(f"record missing {missing}")
    ident = rec["userIdentity"] or {}
    ts = datetime.strptime(rec["eventTime"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
    return {
        "event_id": rec["eventID"], "event_time": ts, "event_date": ts.strftime("%Y-%m-%d"),
        "event_source": rec["eventSource"], "event_name": rec["eventName"], "aws_region": rec.get("awsRegion"),
        "source_ip": rec.get("sourceIPAddress"), "user_agent": rec.get("userAgent"),
        "read_only": rec.get("readOnly"), "event_type": rec.get("eventType"),
        "account_id": rec["recipientAccountId"], "identity_type": ident.get("type"),
        "principal_id": ident.get("principalId"), "identity_arn": ident.get("arn"), "actor": _actor(ident),
        "error_code": rec.get("errorCode"), "error_message": rec.get("errorMessage"),
        "request_parameters": _js(rec.get("requestParameters")), "response_elements": _js(rec.get("responseElements")),
        "additional_event_data": _js(rec.get("additionalEventData")), "source_file": source_file, "ingested_at": now,
    }


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def ingest(raw_dir: Path, lake_dir: Path) -> dict:
    """Load new raw files into lake_dir/bronze. Returns run stats."""
    state = lake_dir / "state"
    state.mkdir(parents=True, exist_ok=True)
    manifest_path = state / "manifest.json"
    manifest = json.loads(manifest_path.read_text()) if manifest_path.exists() else {}
    quarantine = lake_dir / "quarantine"
    now = datetime.now(UTC).replace(microsecond=0)

    rows, stats = [], {"files_seen": 0, "files_loaded": 0, "files_skipped": 0, "files_quarantined": 0,
                       "records_loaded": 0, "quarantine": []}
    for path in sorted(raw_dir.rglob("*.json.gz")):
        stats["files_seen"] += 1
        rel = str(path.relative_to(raw_dir))
        digest = _sha256(path)
        if manifest.get(rel, {}).get("sha256") == digest:
            stats["files_skipped"] += 1
            continue
        try:
            with gzip.open(path, "rt") as fh:
                payload = json.load(fh)
            file_rows = [flatten(r, rel, now) for r in payload["Records"]]
        except (OSError, EOFError, ValueError, KeyError, TypeError) as err:
            dest = quarantine / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(path, dest)
            reason = f"{type(err).__name__}: {err}"[:200]
            stats["files_quarantined"] += 1
            stats["quarantine"].append({"file": rel, "reason": reason})
            manifest[rel] = {"sha256": digest, "status": "quarantined", "reason": reason, "at": now.isoformat()}
            continue
        rows.extend(file_rows)
        stats["files_loaded"] += 1
        manifest[rel] = {"sha256": digest, "status": "loaded", "records": len(file_rows), "at": now.isoformat()}

    if rows:
        table = pa.Table.from_pylist(rows, schema=BRONZE_SCHEMA)
        ds.write_dataset(table, lake_dir / "bronze", format="parquet", partitioning=["event_date"],
                         partitioning_flavor="hive", existing_data_behavior="overwrite_or_ignore",
                         basename_template=f"part-{uuid.uuid4().hex[:12]}-{{i}}.parquet")
        stats["records_loaded"] = table.num_rows

    manifest_path.write_text(json.dumps(manifest, indent=1, sort_keys=True))
    return stats
