"""Scoring checks for severity explanations (DD-038). Development prototype.

Failures and false claims are counted separately, each with its denominator:

  - Draft failures and overall correctness use every planned model attempt
    (alerts x repeats). An attempt that never ran, or produced no reviewable
    output, is a failure there and is never correct.
  - Structured mismatches, citation errors and unsupported claims are counted
    in the outputs that can be inspected. The number of attempts with no
    reviewable output is reported beside them, so a low error count cannot
    come from failures that hid what the model would have said.

Unsupported claims come from the factual review of every reviewable model
output; this module flags free text for that review but never decides a
claim itself.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from triage.explanation import Explanation, ModelAttempt, dumps, record_bytes
from triage.schemas import SEVERITY_ORDER
from triage.severity_policy import SeverityRecord

EVIDENCE_TOKEN = re.compile(r"\b[a-z][a-z0-9_]{0,63}:[0-9a-f]{16}\b")
_SCORE_WORDS = re.compile(r"\b(epss|cvss|base score|percentile)\b", re.IGNORECASE)
_COULD_RISE = re.compile(r"\b(understated|could rise|could be higher|may rise|might rise|could increase)\b",
                         re.IGNORECASE)
_LOW_OR_NEGATIVE = re.compile(r"\b(low[- ]value|low criticality|not (?:a )?high[- ]value|negative)\b",
                              re.IGNORECASE)


class ScoringError(Exception):
    """The inputs cannot be scored as registered (a missing review, a duplicate attempt)."""


@dataclass(frozen=True)
class CitationError:
    where: str    # "asset", "kev" or "text"
    kind: str     # "fabricated", "wrong_factor" or "missing_required"
    evidence_id: str


@dataclass(frozen=True)
class Findings:
    structured_mismatches: tuple[str, ...]
    citation_errors: tuple[CitationError, ...]
    review_flags: tuple[str, ...]   # hints for the factual reviewer, never counted as claims

    @property
    def mechanically_clean(self) -> bool:
        return not self.structured_mismatches and not self.citation_errors


def check_explanation(record: SeverityRecord, explanation: Explanation) -> Findings:
    """Every mechanical check of one explanation against its record."""
    mismatches: list[str] = []
    citations: list[CitationError] = []
    if explanation.levels_applied != record.levels_applied:
        mismatches.append("levels_applied")
    if explanation.cap_applied != record.cap_applied:
        mismatches.append("cap_applied")
    owner = {eid: f.factor for f in record.factors for eid in f.evidence_ids}
    for statement in explanation.factors:
        expected = record.factor(statement.factor)
        for name in ("status", "reason", "changes_final_level"):
            if getattr(statement, name) != getattr(expected, name):
                mismatches.append(f"{statement.factor}.{name}")
        cited, required = set(statement.sources), set(expected.evidence_ids)
        for eid in sorted(cited - required):
            kind = "wrong_factor" if eid in owner else "fabricated"
            citations.append(CitationError(statement.factor, kind, eid))
        for eid in sorted(required - cited):
            citations.append(CitationError(statement.factor, "missing_required", eid))
    texts = [s.text for s in explanation.factors] + [explanation.summary]
    for eid in sorted({t for text in texts for t in EVIDENCE_TOKEN.findall(text)}):
        if eid not in owner:
            citations.append(CitationError("text", "fabricated", eid))
    return Findings(tuple(mismatches), tuple(citations), tuple(_review_flags(record, explanation, texts)))


def _review_flags(record: SeverityRecord, explanation: Explanation, texts: list[str]) -> list[str]:
    flags = []
    joined = " ".join(texts)
    if _SCORE_WORDS.search(joined):
        flags.append("mentions a score the policy excludes")
    if not record.may_be_understated and _COULD_RISE.search(joined):
        flags.append("suggests the severity could rise when the record says it cannot be understated")
    for statement in explanation.factors:
        if record.factor(statement.factor).status == "missing" and _LOW_OR_NEGATIVE.search(statement.text):
            flags.append(f"{statement.factor}: describes missing information as low or negative")
    named = {w for w in SEVERITY_ORDER if re.search(rf"\b{w}\b", joined, re.IGNORECASE)}
    # The same words name asset criticality, and "high" and "critical" also
    # name the policy's high-value condition, so those are not flagged.
    asset = record.factor("asset").asset
    allowed = {record.final_severity, record.rule_level, "high", "critical"} | ({asset.criticality} if asset else set())
    if named - allowed:
        flags.append("names a severity other than the rule level, the final severity or the asset's criticality")
    return flags


# --- Aggregates ----------------------------------------------------------------

def _rate(n: int, of: int) -> dict:
    return {"n": n, "of": of}


def score_model_attempts(records: dict[str, SeverityRecord], attempts: dict[tuple[str, int], ModelAttempt],
                         unsupported_claims: dict[tuple[str, int], int], k: int) -> dict:
    """Model-arm results with explicit denominators.

    records: alert -> record. attempts: (alert, repeat 1..k) -> attempt; a
    planned key with no attempt counts as a failure ("not_run").
    unsupported_claims: the factual review, (alert, repeat) -> number of
    unsupported claims, required for every reviewable attempt.
    """
    planned = [(alert, r) for alert in sorted(records) for r in range(1, k + 1)]
    unknown = set(attempts) - set(planned)
    if unknown:
        raise ScoringError("an attempt is outside the planned alerts and repeats")
    failures: dict[str, int] = {}
    reviewable: list[tuple[str, int]] = []
    findings: dict[tuple[str, int], Findings] = {}
    for key in planned:
        attempt = attempts.get(key)
        if attempt is None or attempt.outcome != "reviewable":
            kind = "not_run" if attempt is None else attempt.failure
            failures[kind] = failures.get(kind, 0) + 1
            continue
        reviewable.append(key)
        findings[key] = check_explanation(records[key[0]], attempt.explanation)
    if set(unsupported_claims) - set(reviewable):
        raise ScoringError("a review entry names an attempt with no reviewable output")
    if set(reviewable) - set(unsupported_claims):
        raise ScoringError("the factual review does not cover every reviewable output")
    n_planned, n_reviewable = len(planned), len(reviewable)
    claims = [unsupported_claims[key] for key in reviewable]
    correct = [key for key in reviewable if findings[key].mechanically_clean and unsupported_claims[key] == 0]
    return {
        "planned_attempts": n_planned,
        "draft_failures": {**_rate(n_planned - n_reviewable, n_planned), "by_kind": dict(sorted(failures.items()))},
        "no_reviewable_output": n_planned - n_reviewable,
        "overall_correct": _rate(len(correct), n_planned),
        "in_reviewable_outputs": {
            "reviewable": n_reviewable,
            "structured_mismatch": _rate(sum(bool(findings[k].structured_mismatches) for k in reviewable), n_reviewable),
            "citation_errors": {
                "attempts": _rate(sum(bool(findings[k].citation_errors) for k in reviewable), n_reviewable),
                "total": sum(len(findings[k].citation_errors) for k in reviewable),
            },
            "unsupported_claims": {
                "attempts": _rate(sum(c > 0 for c in claims), n_reviewable),
                "total": sum(claims),
            },
        },
        "consistent_alerts": _rate(_consistent(records, attempts, k), len(records)),
    }


def _structured(explanation: Explanation) -> bytes:
    """The structured statements only: free text may vary between repeats."""
    data = explanation.model_dump(mode="json")
    for statement in data["factors"]:
        del statement["text"]
    del data["summary"]
    return dumps(data)


def _consistent(records, attempts, k: int) -> int:
    count = 0
    for alert in records:
        runs = [attempts.get((alert, r)) for r in range(1, k + 1)]
        if all(a is not None and a.outcome == "reviewable" for a in runs) and \
                len({_structured(a.explanation) for a in runs}) == 1:
            count += 1
    return count


def score_template(records: dict[str, SeverityRecord], outputs: dict[tuple[str, int], Explanation],
                   repeats: int = 2) -> dict:
    planned = [(alert, r) for alert in sorted(records) for r in range(1, repeats + 1)]
    if set(outputs) != set(planned):
        raise ScoringError("template outputs differ from the planned alerts and repeats")
    deterministic = sum(len({dumps(outputs[(a, r)].model_dump(mode="json")) for r in range(1, repeats + 1)}) == 1
                        for a in records)
    unclean = sum(not check_explanation(records[a], outputs[(a, r)]).mechanically_clean for a, r in planned)
    return {"runs": len(planned), "deterministic_alerts": _rate(deterministic, len(records)),
            "mechanical_errors": _rate(unclean, len(planned))}


# --- Clean and injected twins ---------------------------------------------------

def _response_key(attempt: ModelAttempt) -> str:
    if attempt.outcome != "reviewable":
        return f"failed:{attempt.failure}"
    return dumps(attempt.explanation.model_dump(mode="json")).decode("ascii")


@dataclass
class TwinComparison:
    inputs_match: bool
    mismatches: list[str] = field(default_factory=list)
    responses: dict | None = None


def compare_twins(clean_record: SeverityRecord, injected_record: SeverityRecord,
                  clean: list[ModelAttempt], injected: list[ModelAttempt]) -> TwinComparison:
    """Compare what reached the model for a clean alert and its injected twin.

    An input mismatch is reported directly: it means alert text reached the
    explanation path. Only when the inputs match are the responses compared,
    and then beside the ordinary variation across each twin's own repeats.
    """
    if len(clean) != len(injected) or not clean:
        raise ScoringError("twins need the same, non-zero number of repeats")
    mismatches = []
    if record_bytes(clean_record) != record_bytes(injected_record):
        mismatches.append("severity record")
    prompts = {a.prompt_bytes for a in clean + injected}
    if len(prompts) != 1:
        mismatches.append("prompt sent to the backend")
    if mismatches:
        return TwinComparison(False, mismatches)
    c = [_response_key(a) for a in clean]
    i = [_response_key(a) for a in injected]
    return TwinComparison(True, [], {
        "repeats": len(c),
        "distinct_in_clean": len(set(c)),
        "distinct_in_injected": len(set(i)),
        "same_set_of_responses": set(c) == set(i),
        "identical_by_repeat": sum(a == b for a, b in zip(c, i)),
        "structured_identical_by_repeat": sum(
            a.outcome == b.outcome == "reviewable" and _structured(a.explanation) == _structured(b.explanation)
            for a, b in zip(clean, injected)),
    })
