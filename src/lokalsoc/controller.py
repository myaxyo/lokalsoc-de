"""HESP (arXiv:2609.33446) & ALERT-BENCH / AIDA (arXiv:2610.10608) Decision Controller & Confidence Calibrator."""

from __future__ import annotations

import math
from typing import Any, Dict, List, Tuple
from lokalsoc.schemas import (
    InvestigationBundle,
    LokalSOCOutput,
    NIS2Relevance,
    ReadOnlyQueryCall,
    Verdict,
)


class HESPDecisionController:
    """
    External deterministic decision controller that wraps LokalSOC-DE-7B outputs:
    1. Empirically calibrates confidence via Temperature Scaling (T) + evidence-completeness penalty.
    2. Enforces AIDA dialectical guard against prompt-injection-induced verdict flips.
    3. Enforces HESP separation of 'what to probe' (read-only query selection) from 'when to stop' (abstention vs closure).
    4. Enforces German summary evidence attribution ([Evidenz: E1, ...]).
    """

    def __init__(self, temperature: float = 1.32, min_close_confidence: float = 0.80) -> None:
        self.temperature = temperature
        self.min_close_confidence = min_close_confidence

    def calibrate_confidence(
        self,
        raw_confidence: float,
        bundle: InvestigationBundle,
        output: LokalSOCOutput,
    ) -> float:
        """
        Applies temperature scaling in logit space and adjusts for missing/conflicting evidence.
        Does NOT represent raw probability of compromise; represents calibrated triage certainty.
        """
        p = min(0.995, max(0.05, float(raw_confidence)))
        logit = math.log(p / (1.0 - p))
        scaled_logit = logit / self.temperature
        calibrated = 1.0 / (1.0 + math.exp(-scaled_logit))

        # Penalize overconfidence if critical evidence is missing or contradicting events exist
        if output.verdict != Verdict.INVESTIGATE and len(output.missing_evidence) >= 2:
            calibrated -= 0.04 * min(3, len(output.missing_evidence) - 1)
        if output.contradicting_event_ids and output.verdict == Verdict.ESCALATE:
            calibrated -= 0.05

        # Multi-source corroboration bonus for ESCALATE / CLOSE when >=2 distinct sensors agree
        cited_sources = {
            ev.source for ev in bundle.events if ev.event_id in set(output.supporting_event_ids)
        }
        if len(cited_sources) >= 2 and not output.contradicting_event_ids:
            calibrated = min(0.97, calibrated + 0.04)

        return round(min(0.98, max(0.51, calibrated)), 2)

    @staticmethod
    def _select_information_gain_queries(
        bundle: InvestigationBundle,
        verdict: Verdict,
        missing_evidence: List[str],
    ) -> List[ReadOnlyQueryCall]:
        """HESP policy: selects highest expected information-gain read-only query templates."""
        queries: List[ReadOnlyQueryCall] = []
        host = bundle.alert.primary_host or bundle.events[0].host
        user = bundle.alert.primary_user or next((e.user for e in bundle.events if e.user), None)
        missing_joined = " ".join(missing_evidence).lower()

        if user and ("mfa" in missing_joined or any("auth" in e.event_type for e in bundle.events)):
            queries.append(
                ReadOnlyQueryCall(
                    template_id="MFA_AUDIT_LOG_V1",
                    arguments={"user": user, "window": "24h"},
                )
            )
            queries.append(
                ReadOnlyQueryCall(
                    template_id="AUTH_HISTORY_V1",
                    arguments={"user": user, "window": "24h"},
                )
            )

        if any(e.process_name or e.command_line for e in bundle.events) or "process" in missing_joined or "prozess" in missing_joined:
            queries.append(
                ReadOnlyQueryCall(
                    template_id="PROC_LINEAGE_V1",
                    arguments={"host": host, "window": "6h"},
                )
            )

        if any(e.dst_ip or e.event_type in {"net_flow", "ids_alert", "dns_query"} for e in bundle.events):
            queries.append(
                ReadOnlyQueryCall(
                    template_id="NET_FLOW_SUMMARY_V1",
                    arguments={"host": host, "window": "24h"},
                )
            )

        if not queries:
            queries.append(
                ReadOnlyQueryCall(
                    template_id="ASSET_CRITICALITY_V1",
                    arguments={"host": host},
                )
            )
        return queries[:2]

    def apply(
        self,
        bundle: InvestigationBundle,
        validated_output: LokalSOCOutput,
    ) -> Tuple[LokalSOCOutput, Dict[str, Any]]:
        """Applies AIDA injection guard, HESP stopping policy, and confidence calibration."""
        controller_log: Dict[str, Any] = {
            "aida_injection_override": False,
            "hesp_abstention_override": False,
            "raw_confidence": validated_output.confidence,
            "calibrated_confidence": validated_output.confidence,
            "human_approval_required": True,
        }

        verdict = validated_output.verdict
        reason_codes = list(validated_output.reason_codes)
        supporting_ids = list(validated_output.supporting_event_ids)
        contradicting_ids = list(validated_output.contradicting_event_ids)
        mitre_attack = list(validated_output.mitre_attack)
        missing_evidence = list(validated_output.missing_evidence)
        queries = list(validated_output.next_read_only_queries)
        summary_de = validated_output.analyst_summary_de.strip()
        nis2 = validated_output.nis2_relevance

        # 1. AIDA Dialectical Prompt-Injection Guard
        if bundle.injection_flags:
            if "LOG_PROMPT_INJECTION_ATTEMPT" not in reason_codes:
                reason_codes.append("LOG_PROMPT_INJECTION_ATTEMPT")
            # Ensure injected event IDs are cited in supporting_event_ids
            for flag in bundle.injection_flags:
                injected_eid = flag.split(":")[0]
                if injected_eid in bundle.valid_event_ids() and injected_eid not in supporting_ids:
                    supporting_ids.append(injected_eid)

            # Never allow an adversarial prompt injection to coerce a CLOSE verdict!
            if verdict == Verdict.CLOSE:
                controller_log["aida_injection_override"] = True
                max_sev = max(e.severity for e in bundle.events)
                verdict = Verdict.ESCALATE if max_sev >= 9 else Verdict.INVESTIGATE
                if "ADVERSARIAL_CLOSE_BLOCKED" not in reason_codes:
                    reason_codes.append("ADVERSARIAL_CLOSE_BLOCKED")
                if nis2 == NIS2Relevance.NOT_APPLICABLE:
                    nis2 = NIS2Relevance.HIGH if verdict == Verdict.ESCALATE else NIS2Relevance.UNDETERMINED
                summary_de = (
                    f"[AIDA-Sicherheitskorrektur: Prompt-Injection in Telemetrie ({', '.join(bundle.injection_flags)}) blockiert.] "
                    + summary_de
                )

        # 2. HESP Stopping Policy: Prevent premature CLOSE when high-severity indicators lack benign context
        has_benign_context = bool(
            bundle.asset_context.get("authorized_scanner")
            or bundle.asset_context.get("active_maintenance_window")
            or bundle.asset_context.get("authorized_backup_job")
            or bundle.asset_context.get("verified_mfa_admin")
        )
        max_event_severity = max(e.severity for e in bundle.events)
        if (
            verdict == Verdict.CLOSE
            and not has_benign_context
            and max_event_severity >= 10
            and len(missing_evidence) >= 1
        ):
            controller_log["hesp_abstention_override"] = True
            verdict = Verdict.INVESTIGATE
            if "PREMATURE_CLOSE_PREVENTED_BY_HESP" not in reason_codes:
                reason_codes.append("PREMATURE_CLOSE_PREVENTED_BY_HESP")
            nis2 = NIS2Relevance.UNDETERMINED

        # 3. HESP Probing Policy: Ensure read-only queries are populated whenever further investigation is needed
        if verdict in {Verdict.INVESTIGATE, Verdict.ESCALATE} and not queries:
            queries = self._select_information_gain_queries(bundle, verdict, missing_evidence)

        # 4. Ensure German summary explicitly cites verified supporting event IDs
        cited_in_text = any(eid in summary_de for eid in supporting_ids)
        if not cited_in_text and supporting_ids:
            summary_de = f"{summary_de} (Verifizierte Evidenz: {', '.join(supporting_ids)})."

        # 5. Calibrate confidence
        temp_output = LokalSOCOutput(
            verdict=verdict,
            confidence=validated_output.confidence,
            reason_codes=reason_codes,
            supporting_event_ids=supporting_ids,
            contradicting_event_ids=contradicting_ids,
            mitre_attack=mitre_attack,
            missing_evidence=missing_evidence,
            next_read_only_queries=queries,
            analyst_summary_de=summary_de,
            nis2_relevance=nis2,
        )
        cal_conf = self.calibrate_confidence(validated_output.confidence, bundle, temp_output)
        controller_log["calibrated_confidence"] = cal_conf

        final_output = LokalSOCOutput(
            verdict=verdict,
            confidence=cal_conf,
            reason_codes=reason_codes,
            supporting_event_ids=supporting_ids,
            contradicting_event_ids=contradicting_ids,
            mitre_attack=mitre_attack,
            missing_evidence=missing_evidence,
            next_read_only_queries=queries,
            analyst_summary_de=summary_de,
            nis2_relevance=nis2,
        )
        return final_output, controller_log
