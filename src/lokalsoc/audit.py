"""Tamper-evident SHA-256 + keyed HMAC-SHA256 hash-chained investigation audit logger."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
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
    When LOKALSOC_AUDIT_HMAC_KEY (or explicit hmac_key) is supplied, each record also carries
    a keyed HMAC-SHA256 signature (`record_hmac`) so database write access alone cannot forge
    or recompute the chain (remediating audit finding M-3).
    """

    def __init__(
        self,
        db_path: Path | str = "data/audit_trail.db",
        hmac_key: Optional[str] = None,
    ) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        env_mode = os.environ.get("LOKALSOC_ENV", "development").strip().lower()
        resolved_key = hmac_key if hmac_key is not None else os.environ.get("LOKALSOC_AUDIT_HMAC_KEY")
        if env_mode == "production" and (not resolved_key or len(resolved_key.strip()) < 16):
            raise RuntimeError(
                "LOKALSOC_AUDIT_HMAC_KEY (>=16 chars) is required in LOKALSOC_ENV=production to sign audit records."
            )
        self._hmac_key: Optional[bytes] = resolved_key.encode("utf-8") if resolved_key else None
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
                    record_hash TEXT NOT NULL UNIQUE,
                    record_hmac TEXT
                )
                """
            )
            cols = {row[1] for row in conn.execute("PRAGMA table_info(audit_records)").fetchall()}
            if "record_hmac" not in cols:
                conn.execute("ALTER TABLE audit_records ADD COLUMN record_hmac TEXT")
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

    def _compute_hmac(self, record_hash: str, prev_hash: str) -> Optional[str]:
        if self._hmac_key is None:
            return None
        return hmac.new(self._hmac_key, f"{prev_hash}:{record_hash}".encode("utf-8"), hashlib.sha256).hexdigest()

    def log_investigation(
        self,
        bundle: InvestigationBundle,
        output: LokalSOCOutput,
        controller_log: Dict[str, Any],
        model_version: str = "LokalSOC-DE-4B-QLoRA-v3",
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
            record_hmac = self._compute_hmac(record_hash, prev_hash)

            conn.execute(
                """
                INSERT INTO audit_records (
                    timestamp, investigation_id, model_version, bundle_sha256,
                    verdict, confidence, output_json, controller_log_json,
                    human_reviewer, prev_hash, record_hash, record_hmac
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
                    record_hmac,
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
            "record_hmac": record_hmac,
            "hmac_signed": record_hmac is not None,
            "human_reviewer": human_reviewer,
        }

    def verify_chain_integrity(self) -> Dict[str, Any]:
        """Cryptographically verifies every link (and keyed HMAC when configured) in the audit database."""
        with sqlite3.connect(self.db_path) as conn:
            rows = conn.execute(
                """
                SELECT seq_id, timestamp, investigation_id, model_version, bundle_sha256,
                       output_json, controller_log_json, human_reviewer, prev_hash, record_hash, record_hmac
                FROM audit_records ORDER BY seq_id ASC
                """
            ).fetchall()

        expected_prev = GENESIS_HASH
        hmac_verified_count = 0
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
                rec_hmac,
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
            if self._hmac_key is not None:
                expected_hmac = self._compute_hmac(rec_h, prev_h)
                if not rec_hmac or not hmac.compare_digest(rec_hmac, expected_hmac or ""):
                    return {
                        "valid": False,
                        "records_checked": seq_id,
                        "error": f"HMAC signature invalid or missing at seq_id={seq_id}: unauthorized chain rewrite detected",
                    }
                hmac_verified_count += 1
            expected_prev = rec_h

        return {
            "valid": True,
            "records_checked": len(rows),
            "hmac_signing_enabled": self._hmac_key is not None,
            "hmac_verified_records": hmac_verified_count,
            "head_hash": expected_prev,
        }

    def list_recent(self, limit: int = 25) -> List[Dict[str, Any]]:
        with sqlite3.connect(self.db_path) as conn:
            rows = conn.execute(
                """
                SELECT seq_id, timestamp, investigation_id, model_version, verdict,
                       confidence, human_reviewer, prev_hash, record_hash, record_hmac, output_json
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
                "record_hmac": r[9],
                "output": json.loads(r[10]),
            }
            for r in rows
        ]
