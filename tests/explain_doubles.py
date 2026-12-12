"""Synthetic inputs and a stand-in model for the severity-explanation tests (DD-038).

The stand-in is not a model. It reads the severity record from the request,
as a model would, and writes the explanation in its own fixed wording, so the
explanation path, the scoring and the reader test can run end to end
offline. A mode makes it fail, or make a specific kind of error, on purpose.
"""

from __future__ import annotations

import json

from triage.backends.base import BackendError, ChatReply
from triage.schemas import Alert, Enrichment, Gap, ToolResult
from triage.tools.registry import evidence_id

CATALOG = "2026.10.14"


def result(tool: str, args: dict, status: str, data: dict | None = None) -> ToolResult:
    return ToolResult(evidence_id=evidence_id(tool, args), tool=tool, args=args, status=status, data=data,
                      error=None if status == "ok" else "synthetic")


def asset_ok(host: str, criticality: str, exposure: str) -> ToolResult:
    return result("asset_context", {"host": host}, "ok",
                  {"host": host, "role": "synthetic", "criticality": criticality, "exposure": exposure})


def asset_status(host: str, status: str) -> ToolResult:
    return result("asset_context", {"host": host}, status)


def kev_ok(cve: str, in_kev: bool) -> ToolResult:
    # EPSS is present in the lookup on purpose: the policy must ignore it.
    return result("kev_epss_lookup", {"cve": cve}, "ok",
                  {"cve": cve, "in_kev": in_kev, "kev_catalog_version": CATALOG, "epss": 0.97,
                   "epss_percentile": 0.99, "epss_date": "2026-10-14", "unknown_fields": []})


def kev_status(cve: str, status: str) -> ToolResult:
    return result("kev_epss_lookup", {"cve": cve}, status)


def make_alert(rule_level: str, host: str | None = None, cves: tuple[str, ...] = (), *,
               alert_id: str = "synthetic-explain-1", title: str = "Synthetic rule",
               user: str | None = None, event: dict | None = None, warnings: tuple[str, ...] = ()) -> Alert:
    return Alert(alert_id=alert_id, source="synthetic", rule_id="synthetic-rule", rule_title=title,
                 rule_level=rule_level, host=host, user=user, cves=list(cves), event=event or {},
                 ingest_warnings=list(warnings))


def make_enrichment(alert: Alert, results: list[ToolResult], gaps: list[Gap] = ()) -> Enrichment:
    return Enrichment(alert_id=alert.alert_id, status="complete", techniques=[], evidence=results,
                      gaps=list(gaps))


# --- The stand-in model ----------------------------------------------------------

def _effect(record: dict, factor: dict, other: str) -> str:
    if factor["changes_final_level"]:
        return " That adds one level."
    if record["rule_level"] == "critical":
        return " The rule was already critical, so nothing is added."
    return f" With the {other} raise as well, the cap at critical means this adds nothing more on its own."


_ASSET_MISSING = {
    "no_host_on_alert": "No host is named on the alert, so there was nothing to look up; the asset's value is unknown.",
    "host_not_in_inventory": "The inventory has no entry for this host, so its criticality is unknown rather than low.",
    "lookup_failed": "The asset lookup did not complete, so the asset's value is unknown.",
    "invalid_input": "The asset lookup refused the host value, so the asset's value is unknown.",
}
_KEV_MISSING = {
    "lookup_failed": "A KEV lookup did not complete, so KEV status could not be confirmed.",
    "invalid_input": "The KEV lookup refused a CVE value, so KEV status could not be confirmed.",
    "cves_over_cap": "Not every CVE on the alert was looked up, so KEV status could not be confirmed.",
}


def _asset(record: dict, f: dict) -> str:
    if f["status"] == "missing":
        if f["reason"] == "invalid_input" and not f["evidence_ids"]:
            return "The alert's host value was not a valid hostname, so it was never looked up; the asset's value is unknown."
        return _ASSET_MISSING[f["reason"]]
    a = f["asset"]
    text = f"{a['host']} is rated {a['criticality']} and is {a['exposure']}"
    if f["status"] == "qualifies":
        return text + ", so the asset condition is met." + _effect(record, f, "KEV")
    return text + "; that does not meet the asset condition."


def _kev(record: dict, f: dict) -> str:
    if f["status"] == "not_applicable":
        return "No CVE is listed on the alert, so KEV is not relevant here."
    if f["status"] == "missing":
        if f["reason"] == "invalid_input" and not f["evidence_ids"]:
            return "The CVE value on the alert was not a valid CVE ID, so it was never looked up; KEV status is unknown."
        return _KEV_MISSING[f["reason"]]
    if f["status"] == "qualifies":
        listed = ", ".join(c["cve"] for c in f["cves"] if c["in_kev"])
        return (f"{listed} appears in the KEV catalog ({f['kev_catalog_version']}), so the KEV condition is met."
                + _effect(record, f, "asset"))
    checked = ", ".join(c["cve"] for c in f["cves"] if c["lookup"] == "ok")
    return f"{checked} is not in the KEV catalog ({f['kev_catalog_version']})."


def _summary(record: dict) -> str:
    text = f"Severity is {record['final_severity']}"
    if record["levels_applied"]:
        text += f", up {record['levels_applied']} from the rule's {record['rule_level']}"
    text += "."
    if record["cap_applied"] and record["rule_level"] != "critical":
        text += " The critical cap limited the raise."
    if record["may_be_understated"]:
        text += " Some information is missing, so the true severity may be higher."
    return text


def stand_in_explanation(record: dict) -> dict:
    asset, kev = record["factors"]
    return {
        "factors": [
            {"factor": f["factor"], "status": f["status"], "reason": f["reason"],
             "changes_final_level": f["changes_final_level"], "text": write(record, f),
             "sources": list(f["evidence_ids"])}
            for f, write in ((asset, _asset), (kev, _kev))],
        "levels_applied": record["levels_applied"], "cap_applied": record["cap_applied"],
        "summary": _summary(record),
    }


class StandInModel:
    """A Backend that answers from the record in the request. See the module docstring."""

    name = "stand-in"

    def __init__(self, mode: str = "good") -> None:
        self.mode = mode
        self.requests = []

    def chat(self, request):
        self.requests.append(request)
        if self.mode == "backend_error":
            raise BackendError("stand-in: unreachable", error_type="connection_failed")
        if self.mode == "invalid_json":
            return ChatReply(text='{"factors": [')
        record = json.loads(request.messages[1]["content"])["severity_record"]
        out = stand_in_explanation(record)
        if self.mode == "schema":
            out["levels_applied"] = str(out["levels_applied"])
        elif self.mode == "fabricate_citation":
            out["factors"][0]["sources"].append("asset_context:" + "0" * 16)
        elif self.mode == "epss":
            out["summary"] += " Its EPSS score is high."
        elif self.mode == "wrong_status":
            out["factors"][1]["status"] = "does_not_qualify"
        elif self.mode != "good":
            raise ValueError("unknown stand-in mode")
        return ChatReply(text=json.dumps(out))
