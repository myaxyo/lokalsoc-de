"""FastAPI backend service for LokalSOC-DE on-premises SOC deployment."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any, Dict, List, Optional
from fastapi import Depends, FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field

from lokalsoc.audit import TamperEvidentAuditLogger
from lokalsoc.auth import AuthenticatedIdentity, require_analyst, require_auth, resolve_auth_policy
from lokalsoc.baseline_rules import RulesOnlySIEMBaseline
from lokalsoc.controller import HESPDecisionController
from lokalsoc.inference import LokalSOCInferenceEngine
from lokalsoc.nis2_reporter import build_bsi_nis2_draft, build_dfir_iris_case_payload
from lokalsoc.normalizer import AlertNormalizer
from lokalsoc.privacy import PrivacyFilter, ProductivityScoringProhibitedError
from lokalsoc.rag import LocalRegulatoryRAGEngine
from lokalsoc.schemas import (
    APPROVED_QUERY_TEMPLATES,
    InvestigationBundle,
    LokalSOCOutput,
)
from lokalsoc.security import OutputSecurityValidator, PromptInjectionGuard
from lokalsoc.siem_connector import ReadOnlySIEMConnector


PROJECT_ROOT = Path(__file__).resolve().parents[2]


def _default_adapter_dir() -> Path:
    if os.environ.get("LOKALSOC_ADAPTER_PATH"):
        return Path(os.environ["LOKALSOC_ADAPTER_PATH"]).expanduser()
    v3 = PROJECT_ROOT / "checkpoints" / "lokalsoc-qwen3-4b-v3-multisensor"
    if (v3 / "adapters.safetensors").exists():
        return v3
    return PROJECT_ROOT / "checkpoints" / "lokalsoc-qwen3-4b-v2-ait"


def _default_benchmark_path() -> Path:
    v3 = PROJECT_ROOT / "data" / "gold_benchmark_qwen3_v3.json"
    return v3 if v3.exists() else PROJECT_ROOT / "data" / "gold_benchmark_qwen3.json"


def _default_manifest_path() -> Path:
    v3 = PROJECT_ROOT / "data" / "processed_v3" / "manifest_v3.json"
    return v3 if v3.exists() else PROJECT_ROOT / "data" / "manifest.json"


DEFAULT_ADAPTER_PATH = _default_adapter_dir()
DEFAULT_AUDIT_DB = Path(
    os.environ.get("LOKALSOC_AUDIT_DB", PROJECT_ROOT / "data" / "audit_trail.db")
).expanduser()
DEFAULT_MODEL_ID = "mlx-community/Qwen3-4B-Instruct-2507-4bit"
MODEL_ID = os.environ.get("LOKALSOC_MODEL_ID") or os.environ.get("LOKALSOC_MODEL") or DEFAULT_MODEL_ID

app = FastAPI(
    title="LokalSOC-DE — German Cybersecurity Alert Triage API",
    version="0.3.0",
    description="On-premises evidence-grounded German SOC triage with strict schema, read-only queries, § 32 BSIG / DFIR-IRIS drafts, and human approval.",
)

_cors = os.environ.get("LOKALSOC_CORS_ORIGINS", "http://127.0.0.1:8080,http://localhost:8080")
app.add_middleware(
    CORSMiddleware,
    allow_origins=[o.strip() for o in _cors.split(",") if o.strip()],
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type", "X-API-Key", "Authorization"],
)


def _load_calibration_params() -> Dict[str, Any]:
    for candidate in (
        PROJECT_ROOT / "configs" / "controller_calibrated_v3.json",
        PROJECT_ROOT / "configs" / "controller_calibrated.json",
    ):
        if candidate.exists():
            return json.loads(candidate.read_text(encoding="utf-8")).get("parameters", {})
    return {}


audit_logger = TamperEvidentAuditLogger(db_path=DEFAULT_AUDIT_DB)
siem_connector = ReadOnlySIEMConnector.from_env()
rag_engine = LocalRegulatoryRAGEngine()
rules_baseline = RulesOnlySIEMBaseline()
controller = HESPDecisionController(**_load_calibration_params())
privacy_filter = PrivacyFilter()

_inference_engine: Optional[LokalSOCInferenceEngine] = None


def get_inference_engine() -> LokalSOCInferenceEngine:
    global _inference_engine
    if _inference_engine is None:
        adapter_dir = _default_adapter_dir()
        _inference_engine = LokalSOCInferenceEngine(
            base_model_id=MODEL_ID,
            adapter_path=None if os.environ.get("LOKALSOC_VLLM_URL") else (adapter_dir if adapter_dir.exists() else None),
            use_controller=True,
            use_rag=True,
        )
    return _inference_engine


class InvestigateRequest(BaseModel):
    investigation_id: str = Field(default="INV-LIVE-001")
    alert: Dict[str, Any]
    events: List[Dict[str, Any]]
    asset_context: Dict[str, Any] = Field(default_factory=dict)
    use_live_llm: bool = Field(default=True, description="Use local QLoRA LLM inference.")
    human_reviewer: str = Field(default="PENDING_TIER1_ANALYST")


class ExportDraftRequest(BaseModel):
    bundle: InvestigationBundle
    output: LokalSOCOutput
    audit_record: Optional[Dict[str, Any]] = None


@app.get("/api/v1/health")
def health_check() -> Dict[str, Any]:
    adapter_dir = _default_adapter_dir()
    adapter_exists = (adapter_dir / "adapters.safetensors").exists()
    chain_status = audit_logger.verify_chain_integrity()
    auth_policy = resolve_auth_policy()
    siem_backend_configured = siem_connector.config is not None
    return {
        "status": "misconfigured" if auth_policy.error else "healthy",
        "model": MODEL_ID,
        "model_backend": (
            "openai_compatible_fused_lokalsoc"
            if os.environ.get("LOKALSOC_VLLM_URL") and "lokalsoc" in MODEL_ID.lower()
            else "vllm_openai_compatible_base_no_peft"
            if os.environ.get("LOKALSOC_VLLM_URL")
            else "mlx_local"
        ),
        "model_id": MODEL_ID,
        "adapter_checkpoint_ready": adapter_exists,
        "adapter_path": str(adapter_dir),
        "audit_chain_valid": chain_status["valid"],
        "audit_hmac_signing_enabled": chain_status.get("hmac_signing_enabled", False),
        "audit_records_count": chain_status["records_checked"],
        "autonomous_remediation_enabled": False,
        "auth_enabled": auth_policy.error is None and auth_policy.mode != "development_loopback",
        "auth_mode": auth_policy.mode,
        "siem_backend_configured": siem_backend_configured,
        "siem_backend": "opensearch" if siem_backend_configured else "not_configured",
        "human_approval_required_for_close": True,
    }


@app.get("/api/v1/templates")
def get_approved_templates() -> Dict[str, Any]:
    return {
        "count": len(APPROVED_QUERY_TEMPLATES),
        "templates": APPROVED_QUERY_TEMPLATES,
        "policy": "READ_ONLY_PARAMETERIZED_WHITELIST_ONLY",
    }


@app.get("/api/v1/manifest")
def get_dataset_manifest() -> Dict[str, Any]:
    manifest_path = _default_manifest_path()
    if manifest_path.exists():
        return json.loads(manifest_path.read_text(encoding="utf-8"))
    return {"status": "manifest_not_generated_yet"}


@app.get("/api/v1/benchmarks")
def get_benchmark_results() -> Dict[str, Any]:
    bench_path = _default_benchmark_path()
    if bench_path.exists():
        return json.loads(bench_path.read_text(encoding="utf-8"))
    return {"status": "benchmark_not_executed_yet"}


@app.get("/api/v1/samples", dependencies=[Depends(require_auth)])
def get_sample_alerts() -> List[Dict[str, Any]]:
    # Serve multi-sensor samples (Wazuh, Suricata/Zeek, Sysmon) with ground_truth and category stripped (C-4)
    candidates = [
        PROJECT_ROOT / "data" / "processed_v3" / "test_heldout.jsonl",
        PROJECT_ROOT / "data" / "gold_v1" / "gold.jsonl",
        PROJECT_ROOT / "data" / "processed" / "test_heldout.jsonl",
    ]
    samples: List[Dict[str, Any]] = []
    seen_sources = set()
    for path in candidates:
        if not path.exists():
            continue
        for line in path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            ex = json.loads(line)
            src = ex.get("bundle", {}).get("alert", {}).get("source", "wazuh")
            if len(samples) < 12 and (src not in seen_sources or len(samples) >= 3):
                seen_sources.add(src)
                samples.append(
                    {
                        "example_id": ex["example_id"],
                        "bundle": ex["bundle"],
                        "provenance": {
                            "dataset_name": ex["provenance"]["dataset_name"],
                            "license_spdx": ex["provenance"]["license_spdx"],
                        },
                    }
                )
        if len(samples) >= 8:
            break
    return samples


@app.post("/api/v1/investigate")
def investigate_alert(
    req: InvestigateRequest,
    identity: AuthenticatedIdentity = Depends(require_analyst),
) -> Dict[str, Any]:
    try:
        raw_bundle = AlertNormalizer.build_bundle(
            investigation_id=req.investigation_id,
            alert_dict=req.alert,
            raw_events=req.events,
            asset_context=req.asset_context,
        )
        pseudo_bundle, vault = privacy_filter.pseudonymize_bundle(raw_bundle)
    except ProductivityScoringProhibitedError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=422, detail=f"Normalization/Privacy Error: {exc}") from exc

    hardened_bundle, injection_flags = PromptInjectionGuard.inspect_and_harden_bundle(pseudo_bundle)
    hardened_bundle.rag_context_docs = rag_engine.retrieve_for_bundle(hardened_bundle, top_k=3)

    adapter_dir = _default_adapter_dir()
    if req.use_live_llm:
        engine = get_inference_engine()
        output, diagnostics = engine.investigate(hardened_bundle, is_untuned_baseline=False)
        model_ver = (
            f"{MODEL_ID}+openai-compatible-fused"
            if os.environ.get("LOKALSOC_VLLM_URL") and "lokalsoc" in MODEL_ID.lower()
            else f"{MODEL_ID}+vLLM-base-no-PEFT"
            if os.environ.get("LOKALSOC_VLLM_URL")
            else f"{MODEL_ID}+MLX-adapter-{adapter_dir.name}"
            if (adapter_dir / "adapters.safetensors").exists()
            else f"{MODEL_ID}+untuned-scaffold"
        )
    else:
        raw_out = rules_baseline.predict(hardened_bundle)
        validated_out, val_diag = OutputSecurityValidator.validate_and_enforce_referential_integrity(
            raw_out, hardened_bundle
        )
        output, ctrl_log = controller.apply(hardened_bundle, validated_out)
        diagnostics = {**val_diag, "controller_log": ctrl_log, "latency_ms": 1.2}
        model_ver = "Rules-Baseline+Controller"

    executed_queries = siem_connector.execute_batch(output.next_read_only_queries)
    audit_entry = audit_logger.log_investigation(
        bundle=hardened_bundle,
        output=output,
        controller_log=diagnostics.get("controller_log", {}),
        model_version=model_ver,
        human_reviewer=identity.subject,
    )
    bsi_draft = build_bsi_nis2_draft(hardened_bundle, output, audit_entry)
    iris_case = build_dfir_iris_case_payload(hardened_bundle, output, audit_entry)

    return {
        "investigation_id": hardened_bundle.investigation_id,
        "pseudonymized_bundle": hardened_bundle.model_dump(),
        "pseudonym_vault_tokens_count": len(vault),
        "injection_flags": injection_flags,
        "rag_context_docs": hardened_bundle.rag_context_docs,
        "output": output.model_dump(),
        "executed_read_only_queries": executed_queries,
        "bsi_nis2_draft": bsi_draft,
        "dfir_iris_case": iris_case,
        "diagnostics": diagnostics,
        "audit_record": audit_entry,
    }


@app.post("/api/v1/export/bsi-nis2")
def export_bsi_nis2(
    req: ExportDraftRequest,
    _identity: AuthenticatedIdentity = Depends(require_analyst),
) -> Dict[str, Any]:
    return build_bsi_nis2_draft(req.bundle, req.output, req.audit_record)


@app.post("/api/v1/export/dfir-iris")
def export_dfir_iris(
    req: ExportDraftRequest,
    _identity: AuthenticatedIdentity = Depends(require_analyst),
) -> Dict[str, Any]:
    return build_dfir_iris_case_payload(req.bundle, req.output, req.audit_record)


@app.get("/api/v1/audit")
def list_audit_records(
    limit: int = 25,
    _identity: AuthenticatedIdentity = Depends(require_analyst),
) -> Dict[str, Any]:
    integrity = audit_logger.verify_chain_integrity()
    records = audit_logger.list_recent(limit=limit)
    return {
        "chain_integrity": integrity,
        "records": records,
    }


@app.get("/", response_class=HTMLResponse)
def serve_dashboard() -> HTMLResponse:
    dashboard_html = PROJECT_ROOT / "frontend" / "index.html"
    if dashboard_html.exists():
        return HTMLResponse(content=dashboard_html.read_text(encoding="utf-8"))
    return HTMLResponse(content="<h1>LokalSOC-DE Backend Active</h1>")
