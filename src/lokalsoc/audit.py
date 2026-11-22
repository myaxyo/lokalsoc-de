"""Tamper-evident SHA-256 hash-chained investigation audit logger (SQLite / PostgreSQL compatible)."""

from __future__ import annotations

import hashlib
import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from lokalsoc.schemas import InvestigationBundle, LokalSOCOutput


GENESIS_HASH = "0" * 64


class TamperEvidentAuditLogger:
    """
    Appends every investigation decision to an append-only hash-chained SQLite/PostgreSQL audit log.
    Each record's SHA-256 hash covers (prev_hash, timestamp, investigation_id, model_version,
    bundle_sha256, output_json, controller_log_json, human_reviewer).
    """

    def __init__(self, db_path: Path | str = "data/audit_trail.db") -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _init_db(self) -> None:
        with sqlite3.connect(self.db_path) as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS audit_records (
                    seq_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    investigation_id TEXT NOT NULL,
                    model_version TEXT NOT NULL,
                    bundle_sha256 TEXT NOT NULL,
                    verdict TEXT NOT NULL,
                    confidence REAL NOT NULL,
                    output_json TEXT NOT NULL,
                    controller_log_json TEXT NOT NULL,
                    human_reviewer TEXT NOT NULL,
                    prev_hash TEXT NOT NULL,
                    record_hash TEXT NOT NULL UNIQUE
                )
                """
            )
            conn.commit()

    @staticmethod
    def _compute_record_hash(
        prev_hash: str,
        timestamp: str,
        investigation_id: str,
        model_version: str,
        bundle_sha256: str,
        output_json: str,
        controller_log_json: str,
        human_reviewer: str,
    ) -> str:
        payload = (
            f"{prev_hash}|{timestamp}|{investigation_id}|{model_version}|"
            f"{bundle_sha256}|{output_json}|{controller_log_json}|{human_reviewer}"
        )
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()

    def log_investigation(
        self,
        bundle: InvestigationBundle,
        output: LokalSOCOutput,
        controller_log: Dict[str, Any],
        model_version: str = "LokalSOC-DE-7B-QLoRA-v1",
        human_reviewer: str = "PENDING_HUMAN_ANALYST_REVIEW",
    ) -> Dict[str, Any]:
        timestamp = datetime.now(timezone.utc).isoformat()
        bundle_json = json.dumps(bundle.model_dump(), sort_keys=True, ensure_ascii=False)
        bundle_sha256 = hashlib.sha256(bundle_json.encode("utf-8")).hexdigest()
        output_json = json.dumps(output.model_dump(), sort_keys=True, ensure_ascii=False)
        ctrl_json = json.dumps(controller_log, sort_keys=True, ensure_ascii=False)

        with sqlite3.connect(self.db_path) as conn:
            row = conn.execute(
                "SELECT record_hash FROM audit_records ORDER BY seq_id DESC LIMIT 1"
            ).fetchone()
            prev_hash = row[0] if row else GENESIS_HASH

            record_hash = self._compute_record_hash(
                prev_hash=prev_hash,
                timestamp=timestamp,
                investigation_id=bundle.investigation_id,
                model_version=model_version,
                bundle_sha256=bundle_sha256,
                output_json=output_json,
                controller_log_json=ctrl_json,
                human_reviewer=human_reviewer,
            )

            conn.execute(
                """
                INSERT INTO audit_records (
                    timestamp, investigation_id, model_version, bundle_sha256,
                    verdict, confidence, output_json, controller_log_json,
                    human_reviewer, prev_hash, record_hash
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    timestamp,
                    bundle.investigation_id,
                    model_version,
                    bundle_sha256,
                    output.verdict.value,
                    output.confidence,
                    output_json,
                    ctrl_json,
                    human_reviewer,
                    prev_hash,
                    record_hash,
                ),
            )
            conn.commit()

        return {
            "timestamp": timestamp,
            "investigation_id": bundle.investigation_id,
            "model_version": model_version,
            "bundle_sha256": bundle_sha256,
            "prev_hash": prev_hash,
            "record_hash": record_hash,
            "human_reviewer": human_reviewer,
        }

    def verify_chain_integrity(self) -> Dict[str, Any]:
        """Cryptographically verifies every link in the hash-chained audit database."""
        with sqlite3.connect(self.db_path) as conn:
            rows = conn.execute(
                """
                SELECT seq_id, timestamp, investigation_id, model_version, bundle_sha256,
                       output_json, controller_log_json, human_reviewer, prev_hash, record_hash
                FROM audit_records ORDER BY seq_id ASC
                """
            ).fetchall()

        expected_prev = GENESIS_HASH
        for r in rows:
            (
                seq_id,
                timestamp,
                inv_id,
                model_ver,
                bundle_sha,
                out_json,
                ctrl_json,
                reviewer,
                prev_h,
                rec_h,
            ) = r
            if prev_h != expected_prev:
                return {
                    "valid": False,
                    "records_checked": seq_id,
                    "error": f"Chain break at seq_id={seq_id}: prev_hash mismatch",
                }
            recomputed = self._compute_record_hash(
                prev_h, timestamp, inv_id, model_ver, bundle_sha, out_json, ctrl_json, reviewer
            )
            if recomputed != rec_h:
                return {
                    "valid": False,
                    "records_checked": seq_id,
                    "error": f"Tampering detected at seq_id={seq_id}: hash mismatch",
                }
            expected_prev = rec_h

        return {
            "valid": True,
            "records_checked": len(rows),
            "head_hash": expected_prev,
        }

    def list_recent(self, limit: int = 25) -> List[Dict[str, Any]]:
        with sqlite3.connect(self.db_path) as conn:
            rows = conn.execute(
                """
                SELECT seq_id, timestamp, investigation_id, model_version, verdict,
                       confidence, human_reviewer, prev_hash, record_hash, output_json
                FROM audit_records ORDER BY seq_id DESC LIMIT ?
                """,
                (limit,),
            ).fetchall()
        return [
            {
                "seq_id": r[0],
                "timestamp": r[1],
                "investigation_id": r[2],
                "model_version": r[3],
                "verdict": r[4],
                "confidence": r[5],
                "human_reviewer": r[6],
                "prev_hash": r[7],
                "record_hash": r[8],
                "output": json.loads(r[9]),
            }
            for r in rows
        ]
