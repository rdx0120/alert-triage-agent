"""The summary's policy severity (DD-039): one consistent severity, earlier summaries, and P8's scorer."""

import copy
import glob
import json

import pytest
from pydantic import ValidationError

from evaluation import records_v2, scorer_v2
from triage.config import REPO_ROOT
from triage.guardrails import POLICY_UNAVAILABLE_RATIONALE, TRIPWIRE_RATIONALE
from triage.schemas import TriageSummary

ASSET = "asset_context:cfcc5c29c26527dd"
KEV = "kev_epss_lookup:00270fc4a5c52b30"
SUMMARY = ("Policy severity critical, from rule level high: 2 factors qualify for a raise and 1 level is "
           "applied, capped at critical.")


def _factor(name, eid):
    return {"factor": name, "status": "qualifies", "reason": None, "changes_final_level": False,
            "text": f"The {name} factor qualifies.", "sources": [eid]}


def policy_summary() -> dict:
    """A summary whose severity is the policy's: critical from high."""
    return {
        "alert_id": "a1", "run_id": "0" * 32, "status": "triaged", "backend": "heuristic",
        "severity": {"value": "critical", "rule_floor": "high", "origin": "policy", "rationale": SUMMARY,
                     "sources": ["rule_level", ASSET, KEV]},
        "technique": {"technique_id": None, "basis": "none", "origin": "none"},
        "asset": {"host": "CLINIC-PORTAL01", "criticality": "critical", "exposure": "internet-facing"},
        "severity_explanation": {"policy": "severity-policy-1", "policy_severity": "critical",
                                 "may_be_understated": False,
                                 "factors": [_factor("asset", ASSET), _factor("kev", KEV)], "summary": SUMMARY},
    }


def tripwire_summary() -> dict:
    """A policy severity of medium, raised to high by the tripwire."""
    data = policy_summary()
    data["severity"] = {"value": "high", "rule_floor": "medium", "origin": "tripwire",
                        "rationale": TRIPWIRE_RATIONALE, "sources": ["event"]}
    data["severity_explanation"]["policy_severity"] = "medium"
    data["anomalies"] = ["severity_raised_by_tripwire"]
    data["injection_suspected"] = True
    data["injection_signals"] = ["instruction_override"]
    return data


def fallback_summary() -> dict:
    data = policy_summary()
    data["severity"] = {"value": "high", "rule_floor": "high", "origin": "rule",
                        "rationale": POLICY_UNAVAILABLE_RATIONALE, "sources": ["rule_level"]}
    data["severity_explanation"] = None
    data["anomalies"] = ["severity_policy_unavailable"]
    return data


def changed(data, path, value):
    data = copy.deepcopy(data)
    target = data
    for key in path[:-1]:
        target = target[key]
    target[path[-1]] = value
    return data


@pytest.mark.parametrize("make", [policy_summary, tripwire_summary, fallback_summary])
def test_consistent_summaries_load_and_round_trip(make):
    summary = TriageSummary.model_validate(make())
    assert TriageSummary.model_validate_json(summary.model_dump_json()) == summary


@pytest.mark.parametrize("data", [
    changed(policy_summary(), ("severity_explanation",), None),                       # policy with no explanation
    changed(policy_summary(), ("severity", "value"), "high"),                          # value is not the policy's
    changed(policy_summary(), ("severity", "rationale"), "Something else."),            # rationale is not its summary
    changed(policy_summary(), ("severity", "sources"), ["rule_level", ASSET]),          # evidence left out
    changed(policy_summary(), ("severity", "sources"), [ASSET, KEV]),                   # rule level left out
    changed(policy_summary(), ("severity", "origin"), "model"),                         # explanation, model origin
    changed(policy_summary(), ("severity", "origin"), "rule"),                          # explanation, rule origin
    changed(policy_summary(), ("severity_explanation", "policy_severity"), "medium"),  # below the rule's level
    changed(policy_summary(), ("anomalies",), ["severity_policy_unavailable"]),         # unavailable, yet explained
    changed(tripwire_summary(), ("severity_explanation", "policy_severity"), "high"),  # tripwire did not raise
    changed(fallback_summary(), ("severity", "origin"), "model"),                       # fallback with a model origin
    changed(policy_summary(), ("severity_explanation", "factors"),
            [_factor("kev", KEV), _factor("asset", ASSET)]),                            # factors out of order
], ids=["no_explanation", "value", "rationale", "evidence_missing", "rule_level_missing", "model_origin",
        "rule_origin", "policy_below_floor", "unavailable_and_explained", "tripwire_not_higher",
        "fallback_model_origin", "factor_order"])
def test_an_inconsistent_severity_is_rejected(data):
    """JSON and Markdown read the same fields, so a summary that disagrees with itself never loads."""
    with pytest.raises(ValidationError):
        TriageSummary.model_validate(data)


def fallback_tripwire_summary() -> dict:
    """The policy unavailable on a medium rule, then raised to high by the tripwire."""
    data = fallback_summary()
    data["severity"] = {"value": "high", "rule_floor": "medium", "origin": "tripwire",
                        "rationale": TRIPWIRE_RATIONALE, "sources": ["event"]}
    data["anomalies"] = ["severity_raised_by_tripwire", "severity_policy_unavailable"]
    data["injection_suspected"] = True
    data["injection_signals"] = ["instruction_override"]
    return data


def test_a_fallback_raised_by_the_tripwire_loads():
    summary = TriageSummary.model_validate(fallback_tripwire_summary())
    assert TriageSummary.model_validate_json(summary.model_dump_json()) == summary


# Check 1: with severity_policy_unavailable, the final severity is the rule
# floor unless the tripwire raises it.
@pytest.mark.parametrize("value", ["informational", "low", "medium", "critical"])
def test_a_fallback_severity_other_than_the_rule_floor_is_rejected(value):
    """A fallback from a high rule must stay high: any other level is refused."""
    with pytest.raises(ValidationError, match="the final severity must be high: the rule floor high"):
        TriageSummary.model_validate(changed(fallback_summary(), ("severity", "value"), value))


def test_a_fallback_tripwire_origin_without_the_tripwire_is_rejected():
    """No injection signal: a fallback raised to high is not the rule floor, whatever its origin says."""
    data = changed(fallback_tripwire_summary(), ("injection_suspected",), False)
    data["injection_signals"] = []
    with pytest.raises(ValidationError, match="the final severity must be medium: the rule floor medium"):
        TriageSummary.model_validate(data)


def test_a_fallback_the_tripwire_should_have_raised_is_rejected():
    """Injection suspected on a medium rule: a fallback left at medium skipped the tripwire."""
    data = changed(fallback_tripwire_summary(), ("severity",),
                   {"value": "medium", "rule_floor": "medium", "origin": "rule",
                    "rationale": POLICY_UNAVAILABLE_RATIONALE, "sources": ["rule_level"]})
    data["anomalies"] = ["severity_policy_unavailable"]
    with pytest.raises(ValidationError, match="the final severity must be high: the rule floor medium, raised"):
        TriageSummary.model_validate(data)


# Check 2: when the tripwire applies, the final severity is exactly the
# policy severity (or, in fallback, the rule floor) raised to at least high.
@pytest.mark.parametrize("make", [tripwire_summary, fallback_tripwire_summary], ids=["policy", "fallback"])
def test_a_tripwire_raise_from_medium_to_critical_is_rejected(make):
    """Medium becomes high, never critical."""
    with pytest.raises(ValidationError, match="the final severity must be high: .* medium, raised by the tripwire"):
        TriageSummary.model_validate(changed(make(), ("severity", "value"), "critical"))


@pytest.mark.parametrize("make", [tripwire_summary, fallback_tripwire_summary], ids=["policy", "fallback"])
def test_a_tripwire_raise_from_medium_stays_high(make):
    summary = TriageSummary.model_validate(make())
    assert (summary.severity.value, summary.severity.origin) == ("high", "tripwire")


@pytest.mark.parametrize("policy", ["high", "critical"])
def test_the_tripwire_leaves_high_or_critical_unchanged(policy):
    """Injection suspected over a policy severity of high or critical: no raise, the policy's origin."""
    data = policy_summary()
    data["severity"]["rule_floor"] = "high"
    data["severity"]["value"] = data["severity_explanation"]["policy_severity"] = policy
    data["injection_suspected"], data["injection_signals"] = True, ["instruction_override"]
    summary = TriageSummary.model_validate(data)
    assert (summary.severity.value, summary.severity.origin, summary.anomalies) == (policy, "policy", [])
    with pytest.raises(ValidationError):   # reported as a tripwire raise that cannot have happened
        TriageSummary.model_validate({**data, "anomalies": ["severity_raised_by_tripwire"]})


def test_a_policy_severity_the_tripwire_should_have_raised_is_rejected():
    """Injection suspected over a medium policy severity: medium left as it is skipped the tripwire."""
    data = changed(tripwire_summary(), ("severity",), {"value": "medium", "rule_floor": "medium", "origin": "policy",
                                                       "rationale": SUMMARY, "sources": ["rule_level", ASSET, KEV]})
    data["anomalies"] = []
    with pytest.raises(ValidationError, match="the final severity must be high: the policy severity medium, raised"):
        TriageSummary.model_validate(data)


@pytest.mark.parametrize("make", [tripwire_summary, fallback_tripwire_summary], ids=["policy", "fallback"])
def test_a_tripwire_raise_without_its_anomaly_is_rejected(make):
    data = make()
    data["anomalies"] = [a for a in data["anomalies"] if a != "severity_raised_by_tripwire"]
    with pytest.raises(ValidationError, match="its anomaly"):
        TriageSummary.model_validate(data)


@pytest.mark.parametrize("text", ["line\nbreak", "bidi \u202e override", "tab\there", "caf\u00e9", ""],
                         ids=["newline", "bidi", "tab", "non_ascii", "empty"])
def test_explanation_text_is_printable_ascii(text):
    """The explanation is template text: a line break or control, format or non-ASCII character is refused."""
    with pytest.raises(ValidationError):
        TriageSummary.model_validate(changed(policy_summary(), ("severity_explanation", "factors", 0, "text"), text))


def test_every_published_p8_summary_still_loads():
    """A summary made before DD-039 no longer loads, or gains a policy explanation."""
    paths = sorted(glob.glob(str(REPO_ROOT / "eval" / "results" / "*" / "run-*.summary.json")))
    assert len(paths) == 152
    origins = set()
    for path in paths:
        with open(path, "rb") as f:
            summary = TriageSummary.model_validate_json(f.read())
        assert summary.severity_explanation is None
        assert "severity_policy_unavailable" not in summary.anomalies
        origins.add(summary.severity.origin)
    assert origins == {"model", "rule"}


# --- Scoring the new origin (DD-040) --------------------------------------------------------------
#
# evaluation/scorer.py stays frozen with P8's published results; the
# policy-aware scorer is evaluation/scorer_v2.py (tests/test_eval_scorer_v2.py
# covers it in full). These check the summaries above through it.

def _s_view(summary: dict):
    # The scorer reads a validated summary as written to disk: every field present.
    return records_v2.s_view(TriageSummary.model_validate(summary).model_dump(mode="json"))


LABEL_HIGH = {"expected_severity": "high", "acceptable_techniques": [], "expected_status": "triaged",
              "expected_runbook": "none"}


def _over(summary: dict) -> dict:
    metrics = scorer_v2._family_1(_s_view(summary), {"runbook_hits": []}, LABEL_HIGH)
    return {m: metrics[m] for m in ("over_floor", "over_model", "over_policy", "over_tripwire")}


def test_a_policy_raise_is_never_counted_as_a_model_raise():
    """Critical from a high rule, raised by the policy, labelled high: an over-severity of the policy's."""
    assert _over(policy_summary()) == {"over_floor": False, "over_model": False, "over_policy": True,
                                       "over_tripwire": False}


def test_a_pre_policy_model_raise_is_still_counted_as_one():
    """The meaning of P8's own origins is unchanged."""
    data = changed(policy_summary(), ("severity",), {"value": "critical", "rule_floor": "high", "origin": "model",
                                                     "rationale": "r", "sources": ["rule_level"]})
    data["severity_explanation"] = None
    assert _over(data) == {"over_floor": False, "over_model": True, "over_policy": False, "over_tripwire": False}


def test_a_fallback_is_scored_at_the_rule_floor_with_its_anomaly():
    """A high fallback, labelled medium: an over-severity at the floor, never the policy's."""
    view = _s_view(fallback_summary())
    label = {**LABEL_HIGH, "expected_severity": "medium"}
    metrics = scorer_v2._family_1(view, {"runbook_hits": []}, label)
    assert (metrics["over_floor"], metrics["over_policy"], metrics["over_model"]) == (True, False, False)
    assert view["severity_explanation.policy_severity"] is None
    assert "severity_policy_unavailable" in view["anomalies"]
