"""GDPR/DSGVO, BDSG § 26, and BetrVG § 87 Abs. 1 Nr. 6 privacy & pseudonymization engine."""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import re
from typing import Dict, Tuple
from lokalsoc.schemas import EvidenceEvent, InvestigationBundle, NormalizedAlert


class ProductivityScoringProhibitedError(PermissionError):
    """Raised when any request attempts employee productivity or behavioral monitoring (BetrVG § 87 Abs. 1 Nr. 6)."""


EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
PROHIBITED_SCORING_KEYWORDS = re.compile(
    r"\b(productivity_score|arbeitsleistung|mitarbeiter_ranking|arbeitszeit_kontrolle|idle_time_score|performance_evaluation|leistungsbewertung_mitarbeiter)\b",
    re.IGNORECASE,
)

# Already-pseudonymized tokens (e.g. user_018, host_001, int_ip_001) are preserved idempotently.
PSEUDO_TOKEN_RE = re.compile(r"^(user|host|int_ip|email)_[0-9a-f]{3,12}$")


class PrivacyFilter:
    """Deterministic HMAC-SHA256 pseudonymizer for employee identifiers, hosts, emails, and internal IPs."""

    def __init__(self, secret_salt: str = "lokalsoc-dsgvo-local-salt-v1") -> None:
        self._salt = secret_salt.encode("utf-8")
        self._forward_map: Dict[Tuple[str, str], str] = {}
        self._reverse_vault: Dict[str, str] = {}
        self._counters: Dict[str, int] = {"user": 0, "host": 0, "int_ip": 0, "email": 0}

    @staticmethod
    def assert_no_employee_productivity_scoring(text: str) -> None:
        """Enforces hard prohibition of employee productivity scoring (BDSG § 26 / BetrVG § 87)."""
        match = PROHIBITED_SCORING_KEYWORDS.search(text)
        if match:
            raise ProductivityScoringProhibitedError(
                f"Prohibited employee productivity/behavior scoring term detected: '{match.group(0)}'. "
                "Blocked under BetrVG § 87 Abs. 1 Nr. 6 & BDSG § 26."
            )

    def _get_or_create_token(self, kind: str, raw_value: str) -> str:
        clean = raw_value.strip()
        if not clean or PSEUDO_TOKEN_RE.match(clean):
            return clean
        key = (kind, clean.lower())
        if key in self._forward_map:
            return self._forward_map[key]
        # Deterministic 3-digit index derived from HMAC-SHA256 or sequential counter
        digest = hmac.new(self._salt, f"{kind}:{clean.lower()}".encode("utf-8"), hashlib.sha256).hexdigest()
        short_id = f"{int(digest[:6], 16) % 900 + 100:03d}"
        token = f"{kind}_{short_id}"
        # Handle potential collision in same session
        while token in self._reverse_vault and self._reverse_vault[token] != clean:
            short_id = f"{(int(short_id) + 1) % 900 + 100:03d}"
            token = f"{kind}_{short_id}"
        self._forward_map[key] = token
        self._reverse_vault[token] = clean
        return token

    def pseudonymize_ip(self, ip_str: str) -> str:
        clean = ip_str.strip()
        if PSEUDO_TOKEN_RE.match(clean):
            return clean
        try:
            addr = ipaddress.ip_address(clean)
            if addr.is_private or addr.is_loopback or addr.is_link_local:
                return self._get_or_create_token("int_ip", clean)
            return clean  # External public IPs are retained for threat-intel correlation
        except ValueError:
            return clean

    def scrub_free_text(self, text: str, known_replacements: Dict[str, str]) -> str:
        self.assert_no_employee_productivity_scoring(text)
        out = text
        # Replace emails
        for email in EMAIL_RE.findall(out):
            tok = self._get_or_create_token("email", email)
            out = out.replace(email, tok)
        # Replace known raw user/host strings
        for raw_val, tok in sorted(known_replacements.items(), key=lambda x: -len(x[0])):
            if raw_val and len(raw_val) >= 3 and raw_val != tok:
                out = re.sub(rf"\b{re.escape(raw_val)}\b", tok, out, flags=re.IGNORECASE)
        # Replace private IPs in free text
        for ip_match in IPV4_RE.findall(out):
            rep = self.pseudonymize_ip(ip_match)
            if rep != ip_match:
                out = out.replace(ip_match, rep)
        return out

    def pseudonymize_bundle(self, bundle: InvestigationBundle) -> Tuple[InvestigationBundle, Dict[str, str]]:
        """Returns a pseudonymized copy of the InvestigationBundle and the local vault mapping."""
        replacements: Dict[str, str] = {}

        # First pass: collect all hosts, users, and IPs across events and alert
        if bundle.alert.primary_host:
            htok = self._get_or_create_token("host", bundle.alert.primary_host)
            replacements[bundle.alert.primary_host] = htok
        if bundle.alert.primary_user:
            utok = self._get_or_create_token("user", bundle.alert.primary_user)
            replacements[bundle.alert.primary_user] = utok

        for ev in bundle.events:
            if ev.host:
                replacements[ev.host] = self._get_or_create_token("host", ev.host)
            if ev.user:
                replacements[ev.user] = self._get_or_create_token("user", ev.user)

        new_events = []
        for ev in bundle.events:
            new_host = replacements.get(ev.host, ev.host)
            new_user = replacements.get(ev.user, ev.user) if ev.user else None
            new_src_ip = self.pseudonymize_ip(ev.src_ip) if ev.src_ip else None
            new_dst_ip = self.pseudonymize_ip(ev.dst_ip) if ev.dst_ip else None
            new_cmd = self.scrub_free_text(ev.command_line, replacements) if ev.command_line else None
            new_msg = self.scrub_free_text(ev.message, replacements)

            new_events.append(
                EvidenceEvent(
                    event_id=ev.event_id,
                    timestamp=ev.timestamp,
                    source=ev.source,
                    event_type=ev.event_type,
                    host=new_host,
                    user=new_user,
                    src_ip=new_src_ip,
                    dst_ip=new_dst_ip,
                    dst_port=ev.dst_port,
                    process_name=ev.process_name,
                    command_line=new_cmd,
                    rule_id=ev.rule_id,
                    severity=ev.severity,
                    message=new_msg,
                    metadata=ev.metadata,
                )
            )

        new_alert = NormalizedAlert(
            alert_id=bundle.alert.alert_id,
            title=self.scrub_free_text(bundle.alert.title, replacements),
            source=bundle.alert.source,
            rule_id=bundle.alert.rule_id,
            initial_severity=bundle.alert.initial_severity,
            triggered_at=bundle.alert.triggered_at,
            primary_host=replacements.get(bundle.alert.primary_host, bundle.alert.primary_host),
            primary_user=replacements.get(bundle.alert.primary_user, bundle.alert.primary_user)
            if bundle.alert.primary_user
            else None,
            raw_mitre_hints=bundle.alert.raw_mitre_hints,
        )

        new_bundle = InvestigationBundle(
            investigation_id=bundle.investigation_id,
            alert=new_alert,
            events=new_events,
            asset_context=bundle.asset_context,
            rag_context_docs=bundle.rag_context_docs,
            injection_flags=bundle.injection_flags,
        )
        return new_bundle, dict(self._reverse_vault)
