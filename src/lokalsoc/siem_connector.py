"""Read-only SIEM / Wazuh query template executor. Strictly blocks any write, shell, or remediation action."""

from __future__ import annotations

from typing import Any, Dict, List
from lokalsoc.schemas import APPROVED_QUERY_TEMPLATES, ReadOnlyQueryCall


class ReadOnlySIEMConnector:
    """
    Executes pre-approved parameterized read-only query templates against a local SIEM/Wazuh store.
    Architecturally incapable of executing raw SQL/SPL/KQL strings, shell commands, or active response actions.
    """

    def execute_template(self, query_call: ReadOnlyQueryCall) -> Dict[str, Any]:
        # Re-validate via Pydantic model to guarantee template whitelist and argument safety
        validated = ReadOnlyQueryCall.model_validate(query_call.model_dump())
        spec = APPROVED_QUERY_TEMPLATES[validated.template_id]
        args = validated.arguments

        # Deterministic read-only parameterized execution (mocked/local index response for offline testing)
        return {
            "status": "READ_ONLY_EXECUTED",
            "template_id": validated.template_id,
            "description_de": spec["description_de"],
            "bound_arguments": args,
            "parameterized_query": spec["readonly_sql_preview"],
            "mutating_action_performed": False,
        }

    def execute_batch(self, queries: List[ReadOnlyQueryCall]) -> List[Dict[str, Any]]:
        return [self.execute_template(q) for q in queries]
