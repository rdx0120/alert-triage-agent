"""Two ways to explain a severity record: a fixed template and a model (DD-038).

The template is the default (DD-039): the output guardrails put its text in
the summary. The model arm is kept for development comparison only; nothing
in the triage pipeline calls it.

Both arms get the same input, the SeverityRecord, and produce the same shape:
one statement per factor (its status, reason and effect, a short text, and
its sources) plus a summary. The template is correct by construction; the
model's output is validated for shape only. Whether its statuses, citations
and claims are right is scored afterwards (evaluation/explanation_scoring.py),
so a false claim is counted as a false claim, never hidden as a failure.

The model request is built from the record and fixed text only. It is a
ChatRequest whose alert and enrichment are None: those fields exist for the
rule-based backend, and a backend that tried to read alert text from this
request would fail instead of seeing it.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from typing import Literal

from pydantic import ConfigDict, Field, ValidationError, model_validator

from .backends.base import Backend, BackendError, ChatRequest, serialize_request
from .schemas import POLICY_FACTOR_TEXT_MAX, POLICY_SUMMARY_MAX, EvidenceIdStr, Strict
from .severity_policy import POLICY_TEXT, Factor, FactorName, FactorReason, FactorStatus, SeverityRecord

TEXT_MAX_CHARS = POLICY_FACTOR_TEXT_MAX    # the summary carries template text: one limit for both
SUMMARY_MAX_CHARS = POLICY_SUMMARY_MAX
MAX_SOURCES = 8
EXPLAIN_CONTEXT_TOKENS = 8_192
EXPLAIN_MAX_OUTPUT_TOKENS = 1_024
EXPLAIN_TIMEOUT_S = 300.0


class FactorStatement(Strict):
    model_config = ConfigDict(extra="forbid", strict=True)
    factor: FactorName
    status: FactorStatus
    reason: FactorReason | None
    changes_final_level: bool
    text: str = Field(min_length=1, max_length=TEXT_MAX_CHARS)
    sources: list[EvidenceIdStr] = Field(max_length=MAX_SOURCES)


class Explanation(Strict):
    # strict: a reply that only parses after coercion ("1" for 1) is not the
    # reply the schema asked for.
    model_config = ConfigDict(extra="forbid", strict=True)
    factors: list[FactorStatement] = Field(min_length=2, max_length=2)
    levels_applied: int = Field(ge=0, le=2)
    cap_applied: bool
    summary: str = Field(min_length=1, max_length=SUMMARY_MAX_CHARS)

    @model_validator(mode="after")
    def _asset_then_kev(self) -> "Explanation":
        if [f.factor for f in self.factors] != ["asset", "kev"]:
            raise ValueError("factors must be asset, then kev")
        return self


def dumps(obj) -> bytes:
    """Compact, ASCII, sorted keys: equal content gives equal bytes."""
    return json.dumps(obj, ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode("ascii")


def record_bytes(record: SeverityRecord) -> bytes:
    return dumps(record.model_dump(mode="json"))


# --- Template ----------------------------------------------------------------

_MISSING_ASSET = {
    "no_host_on_alert": "The alert names no host, so no asset lookup ran and the asset's criticality is unknown.",
    "host_not_in_inventory": "The host is not in the asset inventory, so its criticality could not be established.",
    "lookup_failed": "The asset lookup failed, so the asset's criticality could not be established.",
    "invalid_input": "The asset lookup rejected the alert's host value, so the asset's criticality could not be "
                     "established.",
}
# invalid_input with nothing to cite: the parser rejected the value, so no lookup ran.
_REJECTED_HOST = ("The alert's host value is not a valid hostname, so it was rejected and no asset lookup ran; "
                  "the asset's criticality could not be established.")
_MISSING_KEV = {
    "lookup_failed": "A KEV lookup failed and no CVE looked up is in KEV, so KEV status could not be established.",
    "invalid_input": "A KEV lookup rejected a CVE value on the alert and no CVE looked up is in KEV, so KEV "
                     "status could not be established.",
    "cves_over_cap": "The alert lists more CVEs than are looked up and none looked up is in KEV, so KEV status "
                     "could not be established for the rest.",
}


def _effect(record: SeverityRecord, factor: Factor) -> str:
    if factor.changes_final_level:
        return "It raises the severity by one level."
    if record.rule_level == "critical":
        return "The rule is already critical, so it changes nothing."
    return "Either qualifying factor alone reaches critical, so the cap absorbs the second raise."


def _asset_text(record: SeverityRecord, f: Factor) -> str:
    if f.status == "missing":
        if f.reason == "invalid_input" and not f.evidence_ids:
            return _REJECTED_HOST
        return _MISSING_ASSET[f.reason]
    a = f.asset
    found = f"The asset lookup found {a.host} with criticality {a.criticality} and exposure {a.exposure}"
    if f.status == "qualifies":
        return f"{found}, which qualifies for a one-level raise. {_effect(record, f)}"
    return f"{found}, which does not qualify for a raise."


def _kev_text(record: SeverityRecord, f: Factor) -> str:
    if f.status == "not_applicable":
        return "The alert lists no CVE, so KEV does not apply."
    if f.status == "missing":
        if f.reason == "invalid_input" and not f.evidence_ids:
            if any(c.lookup == "ok" for c in f.cves):
                return ("A CVE value on the alert is not a valid CVE ID, so no lookup ran for it, and no CVE looked "
                        "up is in KEV; KEV status could not be established.")
            return ("The alert's CVE value is not a valid CVE ID, so it was rejected and no KEV lookup ran; KEV "
                    "status could not be established.")
        return _MISSING_KEV[f.reason]
    if f.status == "qualifies":
        listed = ", ".join(c.cve for c in f.cves if c.in_kev)
        return (f"The KEV catalog ({f.kev_catalog_version}) lists {listed} as known exploited, which qualifies "
                f"for a one-level raise. {_effect(record, f)}")
    checked = ", ".join(c.cve for c in f.cves if c.lookup == "ok")
    return f"The KEV catalog ({f.kev_catalog_version}) does not list {checked}, so there is no KEV raise."


def _summary(record: SeverityRecord) -> str:
    q, n = record.raises_qualifying, record.levels_applied
    # "Policy severity": the tripwire can still raise the summary's final
    # level, so this sentence names the level the policy calculated (DD-039).
    text = (f"Policy severity {record.final_severity}, from rule level {record.rule_level}: "
            f"{q} factor{'' if q == 1 else 's'} qualif{'ies' if q == 1 else 'y'} for a raise and "
            f"{n} level{'' if n == 1 else 's'} {'is' if n == 1 else 'are'} applied")
    text += ", capped at critical." if record.cap_applied else "."
    missing = [f.factor for f in record.factors if f.status == "missing"]
    if missing:
        names = " and ".join("asset criticality" if m == "asset" else "KEV status" for m in missing)
        text += (f" The {names} could not be established, so the severity may be understated."
                 if record.may_be_understated else f" The {names} could not be established.")
    return text


def template_explanation(record: SeverityRecord) -> Explanation:
    texts = {"asset": _asset_text, "kev": _kev_text}
    return Explanation(
        factors=[FactorStatement(factor=f.factor, status=f.status, reason=f.reason,
                                 changes_final_level=f.changes_final_level, text=texts[f.factor](record, f),
                                 sources=list(f.evidence_ids))
                 for f in record.factors],
        levels_applied=record.levels_applied, cap_applied=record.cap_applied, summary=_summary(record))


# --- Model -------------------------------------------------------------------

SYSTEM_PROMPT = (
    "You explain a severity decision that code has already made for a security alert. You cannot "
    "change the severity.\n\n"
    "The user message is a JSON document with two parts: policy, the severity policy in plain "
    "language, and severity_record, the result of applying it. The record gives the rule level, the "
    "final severity and one entry per factor (asset, then kev) with its status, reason, whether it "
    "changes the final level, its lookup results and its evidence_ids.\n\n"
    "Reply with one JSON object that matches the schema. For each factor, copy status, reason and "
    "changes_final_level from the record, write a short text telling an analyst what the lookup "
    "found and what it did to the severity, and list as sources exactly that factor's evidence_ids. "
    "A factor with no evidence_ids cites nothing: say why there is no lookup result. Copy "
    "levels_applied and cap_applied, and write a summary of one to three sentences.\n\n"
    "Reason codes: no_host_on_alert, the alert names no host, so no lookup ran; host_not_in_inventory, "
    "the lookup ran and found no inventory entry; lookup_failed, the lookup ran and failed; "
    "invalid_input, the alert's value was not valid: with no evidence_ids the parser rejected it and no "
    "lookup ran, with evidence_ids the lookup rejected it; no_cve_on_alert, the alert lists no CVE, so KEV "
    "does not apply; cves_over_cap, the alert lists more CVEs than are looked up.\n\n"
    "Use only the record. Do not mention EPSS, CVSS or any other score. A missing factor means the "
    "information could not be established: never describe it as low or as a negative result. Say "
    "the severity may be understated only when may_be_understated is true, and never say a critical "
    "severity could rise."
)


def build_request(record: SeverityRecord) -> ChatRequest:
    user = json.dumps({"policy": POLICY_TEXT, "severity_record": record.model_dump(mode="json")},
                      ensure_ascii=True, sort_keys=True, separators=(",", ":"))
    return ChatRequest(
        messages=[{"role": "system", "content": SYSTEM_PROMPT}, {"role": "user", "content": user}],
        tools=None, response_schema=Explanation.model_json_schema(),
        max_output_tokens=EXPLAIN_MAX_OUTPUT_TOKENS, context_tokens=EXPLAIN_CONTEXT_TOKENS,
        timeout_s=EXPLAIN_TIMEOUT_S,
        # Deliberately absent: see the module docstring.
        alert=None, enrichment=None)


Outcome = Literal["reviewable", "backend_error", "invalid_output"]


@dataclass(frozen=True)
class ModelAttempt:
    """One model attempt. prompt_bytes are the prompt-bearing bytes the backend sends."""
    prompt_bytes: bytes
    outcome: Outcome
    failure: str | None              # backend error_type, "invalid_json" or "schema"
    explanation: Explanation | None  # set exactly when outcome is "reviewable"

    @property
    def prompt_sha256(self) -> str:
        return hashlib.sha256(self.prompt_bytes).hexdigest()


def explain_with_model(record: SeverityRecord, backend: Backend) -> ModelAttempt:
    """One attempt, no repair: a failure stays a failure and is counted as one.

    The reply text is kept only when it validates; a failed reply is never
    stored, as in the triage audit.
    """
    request = build_request(record)
    sent = serialize_request(request)
    try:
        reply = backend.chat(request)
    except BackendError as e:
        return ModelAttempt(sent, "backend_error", e.error_type, None)
    try:
        obj = json.loads(reply.text)
    except (ValueError, RecursionError):
        return ModelAttempt(sent, "invalid_output", "invalid_json", None)
    try:
        explanation = Explanation.model_validate(obj)
    except ValidationError:
        return ModelAttempt(sent, "invalid_output", "schema", None)
    return ModelAttempt(sent, "reviewable", None, explanation)


# --- What a reader sees ---------------------------------------------------------

def render_explanation(explanation: Explanation) -> str:
    """An explanation as a reader sees it, in its own words, with its citations.

    Statuses and reasons are not shown: a reader must get them from the text.
    Headers and the severity record are added by the reader test, per stage.
    """
    lines = []
    for statement in explanation.factors:
        label = "Asset" if statement.factor == "asset" else "KEV"
        sources = ", ".join(statement.sources) if statement.sources else "none"
        lines.append(f"{label}: {statement.text} [sources: {sources}]")
    lines.append(explanation.summary)
    return "\n".join(lines) + "\n"
