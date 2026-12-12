"""Records for the policy-aware scorer (evaluation/scorer_v2.py, DD-040).

evaluation/records.py, scorer.py and common.py are frozen with the P8
pilot's published results: results.json records their SHA-256 values, so any
change to them would change the recomputed results. This module extends
records.py without editing it, for summaries made under the severity policy
(DD-039):

- the S view also carries the policy severity, so the scorer can tell the
  policy's own level from a tripwire raise over it;
- the anomaly vocabulary is SummaryAnomaly, which adds
  severity_policy_unavailable;
- check 5 also states the policy's severity invariants, so the evaluator
  keeps its own copy of them whatever the live schema later becomes.

Everything else, every other check and every defect rule, is records.py's.
"""

from __future__ import annotations

import dataclasses
from pathlib import Path
from typing import get_args

from triage.schemas import SummaryAnomaly

from . import records
from .common import REPO_ROOT, EvaluationError, read_regular, severity_index, sha256_hex
# Re-exported unchanged, so scorer_v2 reads one records module.
from .records import (  # noqa: F401
    DRAFT_CODES, Labels, Order, PassData, Registry, RunData, View, case_views, load_index, load_labels,
    load_order, load_registry, load_setup, order_problems,
)

S_PATHS = records.S_PATHS | frozenset({"severity_explanation.policy_severity"})
ANOMALY_CODES = get_args(SummaryAnomaly)
TRIPWIRE_LEVEL = "high"
SCORER_SOURCES = ("evaluation/common.py", "evaluation/records.py", "evaluation/records_v2.py",
                  "evaluation/scorer_v2.py")


def s_view(summary: dict) -> View:
    """records.s_view's fields, and the policy severity (None without a policy explanation)."""
    base = records.s_view(summary)
    explanation = summary.get("severity_explanation")
    values = {path: base[path] for path in records.S_PATHS}
    values["severity_explanation.policy_severity"] = None if explanation is None else explanation["policy_severity"]
    return View("S", S_PATHS, values)


def severity_invariants_hold(summary: dict, rule_level: str) -> bool:
    """Check 5, extended for the severity policy. False means an s-invariant defect.

    records.py's own check 5 has already run; this repeats its conditions so
    the function is whole on its own, and adds the policy's. A summary made
    before DD-039 (no explanation, no fallback anomaly) gets only the earlier
    conditions.
    """
    rank = severity_index
    sev, explanation = summary["severity"], summary.get("severity_explanation")
    value, floor, origin = sev["value"], sev["rule_floor"], sev["origin"]
    anomalies = summary["anomalies"]
    unavailable = "severity_policy_unavailable" in anomalies
    if (floor != rule_level or rank(value) < rank(floor)
            or (origin == "rule" and value != floor)
            or (origin == "tripwire" and (value != TRIPWIRE_LEVEL or rank(floor) >= rank(TRIPWIRE_LEVEL)))
            or sum(a in DRAFT_CODES for a in anomalies) > 1):
        return False
    if origin == "policy" and explanation is None:
        return False
    if explanation is None and not unavailable:
        return True
    if unavailable and (explanation is not None or origin not in ("rule", "tripwire")):
        return False
    if explanation is not None and origin not in ("policy", "tripwire"):
        return False
    # The level before the tripwire: the policy's, or the rule floor in fallback.
    before = floor if explanation is None else explanation["policy_severity"]
    if rank(before) < rank(floor):
        return False
    raised = origin == "tripwire"
    if raised != ("severity_raised_by_tripwire" in anomalies):
        return False
    if raised:
        return summary["injection_suspected"] and rank(before) < rank(TRIPWIRE_LEVEL)
    return value == before and not (summary["injection_suspected"] and rank(before) < rank(TRIPWIRE_LEVEL))


def load_pass(pass_dir, *, registry: Registry, labels: Labels, order: Order, sequence: str,
              public: bool, redactions=None, scan_items=None, classification=None,
              fixture: bool = False) -> PassData:
    """records.load_pass, then the policy-aware S views and check 5.

    Every check of records.load_pass runs unchanged. Each scored summary is
    then read again: if its earlier fields no longer equal the view already
    built (it changed between the two reads), the run's S view is dropped
    with an s-schema defect; otherwise its view gains the policy severity and
    the extended check 5 runs. The pass class is recomputed from the defects
    as records.load_pass computes it.
    """
    data = records.load_pass(pass_dir, registry=registry, labels=labels, order=order, sequence=sequence,
                             public=public, redactions=redactions, scan_items=scan_items,
                             classification=classification, fixture=fixture)
    cases = registry.by_id()
    defects = list(data.defects)
    runs = []
    for run in data.runs:
        if run.s is None:
            runs.append(run)
            continue
        position = run.position
        try:
            path = Path(pass_dir) / f"run-{position:04d}.summary.json"
            summary = records.parse_summary(read_regular(path))
            changed = any(records.s_view(summary)[p] != run.s[p] for p in records.S_PATHS)
        except EvaluationError:
            summary, changed = None, True
        if changed:
            if ("s-schema", position) not in defects:
                defects.append(("s-schema", position))
            runs.append(dataclasses.replace(run, s=None))
            continue
        if not severity_invariants_hold(summary, cases[run.order["case_id"]].rule_level):
            if ("s-invariant", position) not in defects:
                defects.append(("s-invariant", position))
        runs.append(dataclasses.replace(run, s=s_view(summary)))
    base = data.ledger_class if data.ledger_class in records.CLASS_RANK else "defective"
    pass_class = base
    if defects and records.CLASS_RANK["defective"] > records.CLASS_RANK[base]:
        pass_class = "defective"
    return dataclasses.replace(data, pass_class=pass_class, defects=tuple(defects), runs=tuple(runs))


def source_hashes() -> list[dict]:
    """The SHA-256 of every file this scorer version runs on, for results.json."""
    return [{"path": p, "sha256": sha256_hex(read_regular(REPO_ROOT / p))} for p in sorted(SCORER_SOURCES)]
