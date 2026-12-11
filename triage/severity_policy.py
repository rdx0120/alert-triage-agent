"""Severity calculated by code, and the record that explains it (DD-038).

Development prototype: nothing in the triage pipeline calls this module yet.

The policy, in full:
  - Start at the detection rule's level. Severity is never below it.
  - Asset: raise one level when the asset lookup confirms criticality high or
    critical, or exposure internet-facing.
  - KEV: raise one level when the KEV lookup confirms that a CVE on the alert
    is in the catalog. Several KEV CVEs are still one raise.
  - Both: two levels, capped at critical.
  - Missing information never raises severity. Below critical, the record
    says the severity may be understated; at critical it cannot rise.
  - EPSS, CVSS and anything in the alert's text are never used.

The record is the only input to both explanation arms. Its values come from
the rule level, fixed enums, trusted lookup results and whether the parser
rejected a host or CVE value (read from its fixed warnings, which name only
the field). No alert text, no alert ID, and no host or CVE string the lookups
did not validate reaches it,
so two alerts that differ only in attacker-writable fields get byte-identical
records. The injection tripwire is left out for the same reason: it reads
alert text, so including it would let that text change the record.

An enrichment that disagrees with its alert (a host with no asset lookup,
CVEs with no KEV lookup, a status a tool never returns) raises RecordError
rather than producing a record that looks complete.
"""

from __future__ import annotations

from typing import Literal

from pydantic import Field

from .ingest import cve_value_rejected, host_value_rejected
from .schemas import (
    CVE_PATTERN, HOST_PATTERN, EvidenceIdStr, SEVERITY_ORDER, Alert, Enrichment, Severity, Strict, ToolResult,
    severity_rank,
)

POLICY_ID = "severity-policy-1"

POLICY_TEXT = (
    "Start at the detection rule's level; severity is never below it. "
    "Raise one level when the asset lookup confirms criticality high or critical, "
    "or exposure internet-facing. Raise one level when the KEV lookup confirms that a CVE "
    "on the alert is in the KEV catalog; several KEV CVEs are still one raise. "
    "With both raises, add two levels, capped at critical. "
    "Missing information never raises severity: below critical it means the severity may "
    "be understated, and at critical severity cannot rise. "
    "EPSS, CVSS and the alert's own text are never used."
)

HIGH_VALUE_CRITICALITY = ("high", "critical")
HIGH_VALUE_EXPOSURE = "internet-facing"

FactorName = Literal["asset", "kev"]
FactorStatus = Literal["qualifies", "does_not_qualify", "missing", "not_applicable"]
FactorReason = Literal["no_host_on_alert", "host_not_in_inventory", "lookup_failed", "invalid_input",
                       "no_cve_on_alert", "cves_over_cap"]
LookupOutcome = Literal["ok", "lookup_failed", "invalid_input"]

_FAILED = {"error": "lookup_failed", "invalid_input": "invalid_input"}


class RecordError(Exception):
    """The enrichment cannot be turned into a trustworthy record (fail closed)."""


class AssetFinding(Strict):
    # Taken from the inventory row, not from the alert.
    host: str = Field(pattern=HOST_PATTERN)
    criticality: Literal["low", "medium", "high", "critical"]
    exposure: Literal["internal", "internet-facing"]


class CveFinding(Strict):
    # A failed lookup carries no CVE string: an invalid value is alert text.
    lookup: LookupOutcome
    cve: str | None = Field(default=None, pattern=CVE_PATTERN)
    in_kev: bool | None = None
    evidence_id: EvidenceIdStr


class Factor(Strict):
    factor: FactorName
    status: FactorStatus
    reason: FactorReason | None
    # True when removing this factor alone would lower the final severity.
    # Under the cap, two qualifying factors can each be false: either one
    # alone reaches critical.
    changes_final_level: bool
    # The lookups a reader should trace this factor's status to. Empty when
    # no lookup ran, so nothing has to be cited.
    evidence_ids: list[EvidenceIdStr]
    asset: AssetFinding | None = None
    cves: list[CveFinding] = []
    kev_catalog_version: str | None = Field(default=None, pattern=r"^[0-9A-Za-z.:-]{1,32}$")


class SeverityRecord(Strict):
    policy: Literal["severity-policy-1"]
    rule_level: Severity
    final_severity: Severity
    raises_qualifying: int = Field(ge=0, le=2)
    levels_applied: int = Field(ge=0, le=2)
    cap_applied: bool
    may_be_understated: bool
    factors: list[Factor] = Field(min_length=2, max_length=2)

    def factor(self, name: str) -> Factor:
        return next(f for f in self.factors if f.factor == name)

    def evidence_ids(self) -> set[str]:
        return {eid for f in self.factors for eid in f.evidence_ids}


def _raised(rule_level: str, raises: int) -> str:
    return SEVERITY_ORDER[min(severity_rank(rule_level) + raises, len(SEVERITY_ORDER) - 1)]


def _results(enrichment: Enrichment, tool: str) -> list[ToolResult]:
    return [r for r in enrichment.evidence if r.tool == tool]


def _asset(alert: Alert, enrichment: Enrichment) -> dict:
    results = _results(enrichment, "asset_context")
    if alert.host is None:
        if results:
            raise RecordError("an asset lookup ran for an alert with no host")
        if host_value_rejected(alert):
            # The alert had a host value the parser rejected, so no lookup ran:
            # invalid, not absent. Only the reason code is kept, never the value.
            return {"status": "missing", "reason": "invalid_input", "evidence_ids": []}
        return {"status": "missing", "reason": "no_host_on_alert", "evidence_ids": []}
    if len(results) != 1:
        raise RecordError("an alert with a host needs exactly one asset lookup")
    result = results[0]
    ids = [result.evidence_id]
    if result.status == "not_found":
        # Not a low-value host: its criticality could not be established.
        return {"status": "missing", "reason": "host_not_in_inventory", "evidence_ids": ids}
    if result.status != "ok":
        return {"status": "missing", "reason": _FAILED[result.status], "evidence_ids": ids}
    try:
        finding = AssetFinding.model_validate(
            {k: result.data.get(k) for k in ("host", "criticality", "exposure")})
    except ValueError:
        raise RecordError("the asset lookup returned values outside the policy's set") from None
    qualifies = finding.criticality in HIGH_VALUE_CRITICALITY or finding.exposure == HIGH_VALUE_EXPOSURE
    return {"status": "qualifies" if qualifies else "does_not_qualify", "reason": None,
            "evidence_ids": ids, "asset": finding}


def _kev(alert: Alert, enrichment: Enrichment) -> dict:
    results = _results(enrichment, "kev_epss_lookup")
    # A CVE value the parser rejected was never looked up, so it cannot be a
    # confirmed negative: KEV status is missing unless another CVE is in KEV.
    rejected = cve_value_rejected(alert)
    if not alert.cves:
        if results:
            raise RecordError("a KEV lookup ran for an alert with no CVE")
        if rejected:
            return {"status": "missing", "reason": "invalid_input", "evidence_ids": []}
        return {"status": "not_applicable", "reason": "no_cve_on_alert", "evidence_ids": []}
    if not results:
        raise RecordError("an alert with CVEs needs at least one KEV lookup")
    findings: list[CveFinding] = []
    versions: set[str] = set()
    for result in results:
        if result.status == "ok":
            if not isinstance(result.data.get("in_kev"), bool):
                raise RecordError("the KEV lookup returned no membership answer")
            versions.add(result.data.get("kev_catalog_version"))
            try:
                findings.append(CveFinding(lookup="ok", cve=result.data.get("cve"), in_kev=result.data["in_kev"],
                                           evidence_id=result.evidence_id))
            except ValueError:
                raise RecordError("the KEV lookup returned a CVE outside the accepted form") from None
        elif result.status in _FAILED:
            findings.append(CveFinding(lookup=_FAILED[result.status], evidence_id=result.evidence_id))
        else:
            # The KEV tool answers every valid CVE; "not found" is not a state it has.
            raise RecordError("the KEV lookup returned a status it never returns")
    if len(versions) > 1:
        raise RecordError("KEV lookups disagree on the catalog version")
    version = versions.pop() if versions else None
    if any(f.lookup == "ok" for f in findings) and not isinstance(version, str):
        raise RecordError("the KEV lookup returned no catalog version")
    common = {"cves": findings, "kev_catalog_version": version}
    positive = [f.evidence_id for f in findings if f.in_kev]
    if positive:
        # One confirmed KEV CVE is the whole raise; other lookups cannot change it.
        return {"status": "qualifies", "reason": None, "evidence_ids": positive, **common}
    failed = [f for f in findings if f.lookup != "ok"]
    over_cap = any(g.kind == "vulnerability" and g.reason == "over_cap" for g in enrichment.gaps)
    if failed or over_cap or rejected:
        reasons = {f.lookup for f in failed} | ({"invalid_input"} if rejected else set())
        reason = ("lookup_failed" if "lookup_failed" in reasons
                  else "invalid_input" if "invalid_input" in reasons else "cves_over_cap")
        return {"status": "missing", "reason": reason, "evidence_ids": [f.evidence_id for f in failed], **common}
    return {"status": "does_not_qualify", "reason": None, "evidence_ids": [f.evidence_id for f in findings],
            **common}


def build_record(alert: Alert, enrichment: Enrichment) -> SeverityRecord:
    """Apply the policy to one alert's enrichment."""
    if enrichment.alert_id != alert.alert_id:
        raise RecordError("the enrichment belongs to a different alert")
    parts = {"asset": _asset(alert, enrichment), "kev": _kev(alert, enrichment)}
    qualifying = sum(p["status"] == "qualifies" for p in parts.values())
    final = _raised(alert.rule_level, qualifying)
    without_one = _raised(alert.rule_level, qualifying - 1) if qualifying else final
    levels = severity_rank(final) - severity_rank(alert.rule_level)
    factors = [Factor(factor=name, changes_final_level=(p["status"] == "qualifies" and without_one != final), **p)
               for name, p in parts.items()]
    missing = any(f.status == "missing" for f in factors)
    return SeverityRecord(
        policy=POLICY_ID, rule_level=alert.rule_level, final_severity=final,
        raises_qualifying=qualifying, levels_applied=levels, cap_applied=levels < qualifying,
        may_be_understated=missing and final != "critical", factors=factors)
