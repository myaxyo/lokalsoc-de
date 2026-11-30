"""FastAPI backend service for LokalSOC-DE-7B local SOC deployment."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any, Dict, List, Optional
from fastapi import Depends, FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, HTMLResponse
from pydantic import BaseModel, Field

from lokalsoc.audit import TamperEvidentAuditLogger
from lokalsoc.auth import AuthenticatedIdentity, require_analyst, require_auth, resolve_auth_policy
from lokalsoc.baseline_rules import RulesOnlySIEMBaseline
from lokalsoc.controller import HESPDecisionController
from lokalsoc.inference import LokalSOCInferenceEngine
from lokalsoc.normalizer import AlertNormalizer
from lokalsoc.privacy import PrivacyFilter, ProductivityScoringProhibitedError
from lokalsoc.rag import LocalRegulatoryRAGEngine
from lokalsoc.schemas import (
    APPROVED_QUERY_TEMPLATES,
    InvestigationBundle,
    LokalSOCOutput,
    ReadOnlyQueryCall,
)
from lokalsoc.security import OutputSecurityValidator, PromptInjectionGuard
from lokalsoc.siem_connector import ReadOnlySIEMConnector


PROJECT_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_ADAPTER_PATH = Path(
    os.environ.get("LOKALSOC_ADAPTER_PATH", PROJECT_ROOT / "checkpoints" / "lokalsoc-qwen3-4b-v2-ait")
).expanduser()
DEFAULT_AUDIT_DB = Path(
    os.environ.get("LOKALSOC_AUDIT_DB", PROJECT_ROOT / "data" / "audit_trail.db")
).expanduser()
DEFAULT_MODEL_ID = "mlx-community/Qwen3-4B-Instruct-2507-4bit"
MODEL_ID = os.environ.get("LOKALSOC_MODEL_ID") or os.environ.get("LOKALSOC_MODEL") or DEFAULT_MODEL_ID
DEFAULT_MANIFEST_PATH = PROJECT_ROOT / "data" / "manifest.json"
DEFAULT_BENCHMARK_PATH = PROJECT_ROOT / "data" / "gold_benchmark_qwen3.json"

app = FastAPI(
    title="LokalSOC-DE-7B — German Cybersecurity Alert Triage API",
    version="0.1.0",
    description="On-premises evidence-grounded German SOC triage with strict schema, read-only queries, and human approval.",
)

# CORS: explicit allowlist only (former wildcard let any website drive the SOC API
# from an analyst's browser). Override via LOKALSOC_CORS_ORIGINS (comma-separated).
_cors = os.environ.get("LOKALSOC_CORS_ORIGINS", "http://127.0.0.1:8080,http://localhost:8080")
app.add_middleware(
    CORSMiddleware,
    allow_origins=[o.strip() for o in _cors.split(",") if o.strip()],
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type", "X-API-Key", "Authorization"],
)


audit_logger = TamperEvidentAuditLogger(db_path=DEFAULT_AUDIT_DB)
siem_connector = ReadOnlySIEMConnector.from_env()
rag_engine = LocalRegulatoryRAGEngine()
rules_baseline = RulesOnlySIEMBaseline()
_calibration_path = PROJECT_ROOT / "configs" / "controller_calibrated.json"
_calibration = json.loads(_calibration_path.read_text(encoding="utf-8"))["parameters"] if _calibration_path.exists() else {}
controller = HESPDecisionController(**_calibration)
privacy_filter = PrivacyFilter()

# Lazy singleton for 7B MLX engine so unit tests can also run fast or invoke live 7B inference
_inference_engine: Optional[LokalSOCInferenceEngine] = None


def get_inference_engine() -> LokalSOCInferenceEngine:
    global _inference_engine
    if _inference_engine is None:
        _inference_engine = LokalSOCInferenceEngine(
            base_model_id=MODEL_ID,
            adapter_path=None if os.environ.get("LOKALSOC_VLLM_URL") else (DEFAULT_ADAPTER_PATH if DEFAULT_ADAPTER_PATH.exists() else None),
            use_controller=True,
            use_rag=True,
        )
    return _inference_engine


class InvestigateRequest(BaseModel):
    investigation_id: str = Field(default="INV-LIVE-001")
    alert: Dict[str, Any]
    events: List[Dict[str, Any]]
    asset_context: Dict[str, Any] = Field(default_factory=dict)
    use_live_llm: bool = Field(default=True, description="Use local 7B QLoRA LLM inference.")
    human_reviewer: str = Field(default="PENDING_TIER1_ANALYST")


@app.get("/api/v1/health")
def health_check() -> Dict[str, Any]:
    adapter_exists = (DEFAULT_ADAPTER_PATH / "adapters.safetensors").exists()
    chain_status = audit_logger.verify_chain_integrity()
    auth_policy = resolve_auth_policy()
    siem_backend_configured = siem_connector.config is not None
    return {
        "status": "misconfigured" if auth_policy.error else "healthy",
        "model": MODEL_ID,
        "model_backend": "vllm_openai_compatible_base_no_peft" if os.environ.get("LOKALSOC_VLLM_URL") else "mlx_local",
        "model_id": MODEL_ID,
        "adapter_checkpoint_ready": adapter_exists,
        "adapter_path": str(DEFAULT_ADAPTER_PATH),
        "audit_chain_valid": chain_status["valid"],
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
    if DEFAULT_MANIFEST_PATH.exists():
        return json.loads(DEFAULT_MANIFEST_PATH.read_text(encoding="utf-8"))
    return {"status": "manifest_not_generated_yet"}


@app.get("/api/v1/benchmarks")
def get_benchmark_results() -> Dict[str, Any]:
    if DEFAULT_BENCHMARK_PATH.exists():
        return json.loads(DEFAULT_BENCHMARK_PATH.read_text(encoding="utf-8"))
    return {"status": "benchmark_not_executed_yet"}


@app.get("/api/v1/samples", dependencies=[Depends(require_auth)])
def get_sample_alerts() -> List[Dict[str, Any]]:
    heldout_path = PROJECT_ROOT / "data" / "processed" / "test_heldout.jsonl"
    if not heldout_path.exists():
        return []
    samples = []
    for line in heldout_path.read_text(encoding="utf-8").splitlines()[:12]:
        if line.strip():
            ex = json.loads(line)
            samples.append(
                {
                    "example_id": ex["example_id"],
                    "bundle": ex["bundle"],
                    "provenance": ex["provenance"],
                }
            )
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

    if req.use_live_llm:
        engine = get_inference_engine()
        output, diagnostics = engine.investigate(hardened_bundle, is_untuned_baseline=False)
        model_ver = (
            f"{MODEL_ID}+vLLM-base-no-PEFT"
            if os.environ.get("LOKALSOC_VLLM_URL")
            else f"{MODEL_ID}+MLX-adapter-{DEFAULT_ADAPTER_PATH.name}"
            if (DEFAULT_ADAPTER_PATH / "adapters.safetensors").exists()
            else f"{MODEL_ID}+untuned-scaffold"
        )
    else:
        raw_out = rules_baseline.predict(hardened_bundle)
        validated_out, val_diag = OutputSecurityValidator.validate_and_enforce_referential_integrity(
            raw_out, hardened_bundle
        )
        output, ctrl_log = controller.apply(hardened_bundle, validated_out)
        diagnostics = {**val_diag, "controller_log": ctrl_log, "latency_ms": 1.2}
        model_ver = "Rules-Baseline+HESP-Controller"

    executed_queries = siem_connector.execute_batch(output.next_read_only_queries)
    audit_entry = audit_logger.log_investigation(
        bundle=hardened_bundle,
        output=output,
        controller_log=diagnostics.get("controller_log", {}),
        model_version=model_ver,
        human_reviewer=identity.subject,
    )

    return {
        "investigation_id": hardened_bundle.investigation_id,
        "pseudonymized_bundle": hardened_bundle.model_dump(),
        "pseudonym_vault_tokens_count": len(vault),
        "injection_flags": injection_flags,
        "rag_context_docs": hardened_bundle.rag_context_docs,
        "output": output.model_dump(),
        "executed_read_only_queries": executed_queries,
        "diagnostics": diagnostics,
        "audit_record": audit_entry,
    }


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
    return HTMLResponse(content="<h1>LokalSOC-DE-7B Backend Active</h1>")
