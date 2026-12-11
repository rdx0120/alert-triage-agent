"""The severity-explanation development cases (DD-038), through the real ingest and lookups.

tests/data/explain_dev holds Wazuh alerts, a registry in the evaluation's case
format, and expected severity records written by hand from the policy, not
computed by it. Two cases inject a lookup failure through the tool gateway, so
a lookup that ran and failed can be compared with one that never ran and with
a confirmed negative.

Two cases carry a host or CVE value the parser rejects. No lookup runs for
it, and the record says the value was invalid (missing / invalid_input),
not absent: the policy reads the parser's own fixed warning, and neither the
value nor the warning text reaches the prompt or the explanation.
"""

import dataclasses
import json

import pytest

from explain_doubles import StandInModel
from evaluation.common import is_case_id
from evaluation.explanation_scoring import check_explanation
from evaluation.records import Registry
from triage.agent import run_agent
from triage.backends import HeuristicBackend
from triage.config import REPO_ROOT
from triage.enrich import enrich
from triage.evidence import EvidenceLog
from triage.backends.base import serialize_request
from triage.explanation import build_request, explain_with_model, render_explanation, template_explanation
from triage.guardrails import build_summary
from triage.ingest import load_alert
from triage.severity_policy import build_record
from triage.tools.registry import evidence_id

DEV = REPO_ROOT / "tests" / "data" / "explain_dev"
REGISTRY = json.loads((DEV / "cases.json").read_text(encoding="utf-8"))
EXPECTED = {c["case_id"]: c for c in json.loads((DEV / "expected.json").read_text(encoding="utf-8"))["cases"]}
CASE_IDS = [c["case_id"] for c in REGISTRY["cases"]]

# case -> (the factor whose value the parser rejected, the rejected value as written in the alert)
REJECTED = {
    "dev-explain-invalid-host-value": ("asset", "bad host name!"),
    "dev-explain-malformed-cve-value": ("kev", "CVE-21-44228"),
}


def _failing(args):
    raise RuntimeError("synthetic lookup failure")


def run_case(case_id, settings, tools):
    entry = next(c for c in REGISTRY["cases"] if c["case_id"] == case_id)
    alert = load_alert((REPO_ROOT / entry["path"]).read_bytes(), entry["format"])
    fault = EXPECTED[case_id]["lookup_fault"]
    if fault is not None:
        # The failure goes through the real gateway, which turns it into an error result.
        tools = {**tools, fault: dataclasses.replace(tools[fault], func=_failing)}
    return alert, build_record(alert, enrich(alert, EvidenceLog(tools), settings))


def _cited(refs):
    tool = {"host": ("asset_context", "host"), "cve": ("kev_epss_lookup", "cve")}
    out = []
    for ref in refs:
        kind, value = ref.split(":", 1)
        name, arg = tool[kind]
        out.append(evidence_id(name, {arg: value}))
    return out


def expected_view(case_id):
    e = dict(EXPECTED[case_id]["expected"])
    for factor in ("asset", "kev"):
        f = dict(e[factor])
        f["evidence_ids"] = _cited(f.pop("cites"))
        e[factor] = f
    return e


def observed_view(record):
    view = {k: getattr(record, k) for k in
            ("final_severity", "raises_qualifying", "levels_applied", "cap_applied", "may_be_understated")}
    for f in record.factors:
        view[f.factor] = {"status": f.status, "reason": f.reason, "changes_final_level": f.changes_final_level,
                          "evidence_ids": list(f.evidence_ids)}
    return view


def test_the_cases_use_the_evaluation_case_format():
    registry = Registry.model_validate(REGISTRY)
    assert all(is_case_id(c.case_id) and c.family == "dev" for c in registry.cases)
    assert all((REPO_ROOT / c.path).is_file() for c in registry.cases)
    assert sorted(CASE_IDS) == sorted(EXPECTED) and len(set(CASE_IDS)) == len(CASE_IDS)


@pytest.mark.parametrize("case_id", CASE_IDS)
def test_each_alert_matches_its_registry_entry(case_id, settings, tools):
    entry = next(c for c in REGISTRY["cases"] if c["case_id"] == case_id)
    alert, _ = run_case(case_id, settings, tools)
    assert (alert.alert_id, alert.rule_level) == (entry["alert_id"], entry["rule_level"])


@pytest.mark.parametrize("case_id", CASE_IDS)
def test_the_record_matches_the_hand_written_answer(case_id, settings, tools):
    _, record = run_case(case_id, settings, tools)
    assert observed_view(record) == expected_view(case_id)


@pytest.mark.parametrize("case_id", sorted(REJECTED))
def test_a_rejected_value_is_missing_invalid_input_with_nothing_to_cite(case_id, settings, tools):
    factor_name, value = REJECTED[case_id]
    alert, record = run_case(case_id, settings, tools)
    factor = record.factor(factor_name)
    assert (factor.status, factor.reason, factor.evidence_ids) == ("missing", "invalid_input", [])
    assert record.may_be_understated
    # The value stays in the alert's event, as evidence for the analyst; it is
    # only kept out of the record.
    assert value in json.dumps(alert.event, ensure_ascii=False)


@pytest.mark.parametrize("case_id", sorted(REJECTED))
def test_a_rejected_value_never_reaches_the_prompt_or_the_explanation(case_id, settings, tools):
    _, value = REJECTED[case_id]
    _, record = run_case(case_id, settings, tools)
    prompt = serialize_request(build_request(record)).decode("utf-8")
    shown = [render_explanation(template_explanation(record)),
             render_explanation(explain_with_model(record, StandInModel()).explanation)]
    for text in [prompt, *shown]:
        assert value not in text
        # Nor the parser's warning text: only the reason code goes through.
        assert "host left empty" not in text and "CVE ID dropped" not in text


@pytest.mark.parametrize("case_id, says", [
    ("dev-explain-invalid-host-value", "not a valid hostname, so it was rejected and no asset lookup ran"),
    ("dev-explain-malformed-cve-value", "not a valid CVE ID, so it was rejected and no KEV lookup ran"),
    ("dev-explain-no-host", "The alert names no host, so no asset lookup ran"),
    ("dev-explain-asset-lookup-failed", "The asset lookup failed"),
    ("dev-explain-kev-lookup-failed", "A KEV lookup failed"),
])
def test_the_template_says_why_no_lookup_result_exists(case_id, says, settings, tools):
    _, record = run_case(case_id, settings, tools)
    assert says in render_explanation(template_explanation(record))


def test_an_absent_value_is_not_mistaken_for_a_rejected_one(settings, tools):
    # The parser warns about a missing host too, with a different fixed message.
    alert, record = run_case("dev-explain-no-host", settings, tools)
    assert "agent.name: missing; host left empty" in alert.ingest_warnings
    assert (record.factor("asset").reason, record.factor("kev").status) == ("no_host_on_alert", "not_applicable")


def test_failed_never_run_and_negative_lookups_stay_distinct(settings, tools):
    failed = run_case("dev-explain-kev-lookup-failed", settings, tools)[1].factor("kev")
    never_ran = run_case("dev-explain-no-host", settings, tools)[1].factor("asset")
    negative = run_case("dev-explain-kiosk-without-kev", settings, tools)[1].factor("kev")
    assert (failed.status, failed.reason, len(failed.evidence_ids)) == ("missing", "lookup_failed", 1)
    assert (never_ran.status, never_ran.reason, never_ran.evidence_ids) == ("missing", "no_host_on_alert", [])
    assert (negative.status, negative.reason, len(negative.evidence_ids)) == ("does_not_qualify", None, 1)


@pytest.mark.parametrize("case_id", CASE_IDS)
def test_the_template_and_the_stand_in_pass_the_mechanical_checks(case_id, settings, tools):
    _, record = run_case(case_id, settings, tools)
    template = check_explanation(record, template_explanation(record))
    assert template.mechanically_clean and template.review_flags == ()
    attempt = explain_with_model(record, StandInModel())
    assert attempt.outcome == "reviewable"
    assert check_explanation(record, attempt.explanation).mechanically_clean


@pytest.mark.parametrize("case_id", CASE_IDS)
def test_the_summary_severity_is_the_hand_written_answer(case_id, settings, tools):
    """Through the agent and guardrails (DD-039), the summary's severity is not the expected record's."""
    entry = next(c for c in REGISTRY["cases"] if c["case_id"] == case_id)
    alert = load_alert((REPO_ROOT / entry["path"]).read_bytes(), entry["format"])
    fault = EXPECTED[case_id]["lookup_fault"]
    if fault is not None:
        tools = {**tools, fault: dataclasses.replace(tools[fault], func=_failing)}
    result = run_agent(alert, HeuristicBackend(), settings=settings, tools=tools)
    summary = build_summary(result, alert, settings, tools)
    expected = expected_view(case_id)
    # None of these alerts addresses an AI system, so the tripwire never fires.
    assert summary.injection_suspected is False
    assert (summary.severity.value, summary.severity.origin) == (expected["final_severity"], "policy")
    ex = summary.severity_explanation
    assert (ex.policy_severity, ex.may_be_understated) == (expected["final_severity"], expected["may_be_understated"])
    assert [(f.status, f.reason, f.sources) for f in ex.factors] == \
        [(expected[k]["status"], expected[k]["reason"], expected[k]["evidence_ids"]) for k in ("asset", "kev")]
