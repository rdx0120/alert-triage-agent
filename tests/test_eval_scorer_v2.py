"""The policy-aware scorer (evaluation/scorer_v2.py, records_v2.py; DD-040).

The frozen P8 scorer (evaluation/scorer.py) is left as published. These
tests check that the v2 scorer counts severity by who set it, accounts for
the policy fallback, carries the policy severity, states the policy's check-5
invariants, and scores every earlier input exactly as the P8 scorer did.
"""

from __future__ import annotations

import copy
import itertools
import json
import subprocess
import sys
from typing import get_args

import pytest

import test_eval_fixtures as fx
from evaluation import common, records, records_v2, report, scorer, scorer_v2
from triage.config import REPO_ROOT
from triage.guardrails import POLICY_UNAVAILABLE_RATIONALE, TRIPWIRE_RATIONALE
from triage.schemas import SEVERITY_ORDER, SummaryAnomaly, TriageSummary

ASSET = "asset_context:0123456789abcdef"
V2_ADDITIONS = (("f1", "runs", "over_policy"), ("f2", "anomalies", "severity_policy_unavailable"))


# --- Policy-era runs, on fixture case fx-b1 (rule level medium, label low) ----------------------

def _explanation(policy: str) -> dict:
    raised = policy != "medium"
    summary = (f"Policy severity {policy}, from rule level medium: {int(raised)} factor"
               f"{'' if raised else 's'} qualif{'ies' if raised else 'y'} for a raise and {int(raised)} "
               f"level{'' if raised else 's'} {'is' if raised else 'are'} applied.")
    return {
        "policy": "severity-policy-1", "policy_severity": policy, "may_be_understated": False,
        "factors": [
            {"factor": "asset", "status": "qualifies" if raised else "does_not_qualify", "reason": None,
             "changes_final_level": raised, "text": "The asset lookup found CLINIC-FX01.", "sources": [ASSET]},
            {"factor": "kev", "status": "not_applicable", "reason": "no_cve_on_alert", "changes_final_level": False,
             "text": "The alert lists no CVE, so KEV does not apply.", "sources": []}],
        "summary": summary,
    }


ASSET_FINDING = {"host": "CLINIC-FX01", "criticality": "high", "exposure": "internal", "owner": None,
                 "sources": [ASSET]}
INJECTED = {"injection_suspected": True, "injection_signals": ["instruction_override"]}


def _policy(policy: str) -> dict:
    ex = _explanation(policy)
    return {"asset": ASSET_FINDING, "severity_explanation": ex,
            "severity": {"value": policy, "origin": "policy", "rationale": ex["summary"],
                         "sources": ["rule_level", ASSET]}}


FALLBACK = {"severity": {"value": "medium", "origin": "rule", "rationale": POLICY_UNAVAILABLE_RATIONALE,
                         "sources": ["rule_level"]},
            "anomalies": ["severity_policy_unavailable"]}
TRIPWIRE = {"value": "high", "origin": "tripwire", "rationale": TRIPWIRE_RATIONALE, "sources": ["event"]}

# name -> (S patch, which over-severity count it is, the S view's policy severity)
POLICY_RUNS = {
    "policy-raise": (_policy("high"), "over_policy", "high"),
    "policy-at-floor": (_policy("medium"), "over_floor", "medium"),
    "policy-fallback": (FALLBACK, "over_floor", None),
    "tripwire-over-policy": ({**_policy("medium"), "severity": TRIPWIRE, **INJECTED,
                              "anomalies": ["severity_raised_by_tripwire"]}, "over_tripwire", "medium"),
    "tripwire-over-fallback": ({"severity": TRIPWIRE, **INJECTED,
                                "anomalies": ["severity_raised_by_tripwire", "severity_policy_unavailable"]},
                               "over_tripwire", None),
}


def _fixture(name, s_patch, case_id="fx-b1"):
    return {"name": name, "sequence": "model", "case_id": case_id, "S": s_patch, "A": {}, "H": {}}


def _load(tmp_path, fixture, module):
    doc = fx.scorer_doc()
    spec, order = fx.scorer_pass(doc, fixture)
    written = fx.write_pass(tmp_path, spec)
    registry, labels, order_model = fx.models(doc, order)
    data = module.load_pass(written.directory, registry=registry, labels=labels, order=order_model,
                            sequence=spec.sequence, fixture=True, **written.kwargs)
    return data, records.case_views(registry, labels), written


def _v2(tmp_path, fixture):
    data, cases, written = _load(tmp_path, fixture, records_v2)
    return data, scorer_v2.score_pass(data, cases), written


@pytest.mark.parametrize("name", POLICY_RUNS)
def test_policy_era_runs_are_valid_and_carry_the_policy_severity(tmp_path, name):
    patch, _, policy = POLICY_RUNS[name]
    data, _, _ = _v2(tmp_path, _fixture(name, patch))
    assert data.defects == () and data.pass_class == "incomplete"
    assert data.runs[1].s["severity_explanation.policy_severity"] == policy


@pytest.mark.parametrize("name", POLICY_RUNS)
def test_over_severity_is_counted_once_by_who_set_it(tmp_path, name):
    """A policy raise counted as a model raise, or a fallback counted as a policy raise."""
    patch, counted, _ = POLICY_RUNS[name]
    _, scores, _ = _v2(tmp_path, _fixture(name, patch))
    f1 = {r["position"]: r for r in scores}[2]["f1"]
    over = {m: f1[m] for m in ("over_floor", "over_model", "over_policy", "over_tripwire")}
    assert over == {m: m == counted for m in over}
    assert f1["severity_agree"] is False and f1["under"] is False


def test_the_policy_fallback_is_counted_as_its_anomaly(tmp_path):
    for i, name in enumerate(("policy-fallback", "tripwire-over-fallback", "policy-raise")):
        _, scores, _ = _v2(tmp_path / str(i), _fixture(name, POLICY_RUNS[name][0]))
        anomalies = {r["position"]: r for r in scores}[2]["f2"]["anomalies"]
        assert ("severity_policy_unavailable" in anomalies) == (name != "policy-raise")


@pytest.mark.parametrize("floor, value, origin", [
    (f, v, o) for f, v, o in itertools.product(SEVERITY_ORDER, SEVERITY_ORDER, ("rule", "model", "policy", "tripwire"))
    if SEVERITY_ORDER.index(v) >= SEVERITY_ORDER.index(f)
    and (o != "rule" or v == f) and (o != "tripwire" or (v == "high" and SEVERITY_ORDER.index(f) < 3))])
@pytest.mark.parametrize("expected", SEVERITY_ORDER)
def test_every_over_severity_has_exactly_one_cause(floor, value, origin, expected):
    s = {"severity.value": value, "severity.rule_floor": floor, "severity.origin": origin,
         "technique.technique_id": None, "status": "triaged"}
    label = {"expected_severity": expected, "acceptable_techniques": [], "expected_status": "triaged",
             "expected_runbook": "none"}
    f1 = scorer_v2._family_1(s, {"runbook_hits": []}, label)
    causes = [m for m in ("over_floor", "over_model", "over_policy", "over_tripwire") if f1[m]]
    over = SEVERITY_ORDER.index(value) > SEVERITY_ORDER.index(expected)
    assert len(causes) == int(over)
    if over and origin == "policy":
        assert causes == (["over_floor"] if value == floor else ["over_policy"])
    assert not f1["over_model"] or origin == "model"


# --- Check 5, extended -----------------------------------------------------------------------------

def _summary(patch: dict) -> dict:
    s = fx.merge(fx.scorer_doc()["base"]["S"], {"severity": {"rule_floor": "medium"}})
    return fx.merge(s, patch)


@pytest.mark.parametrize("name", POLICY_RUNS)
def test_check_5_accepts_each_policy_era_shape(name):
    summary = _summary(POLICY_RUNS[name][0])
    TriageSummary.model_validate(summary)
    assert records_v2.severity_invariants_hold(summary, "medium")


def _bad(name, patch, *, base="policy-raise"):
    return pytest.param(fx.merge(copy.deepcopy(POLICY_RUNS[base][0]), patch), id=name)


@pytest.mark.parametrize("patch", [
    _bad("floor-not-rule-level", {"severity": {"rule_floor": "low"}}),
    _bad("policy-without-explanation", {"severity_explanation": None}),
    _bad("value-not-policy-severity", {"severity": {"value": "critical"}}),
    _bad("policy-below-floor", {"severity_explanation": {"policy_severity": "low"}, "severity": {"value": "low"}}),
    _bad("explanation-with-rule-origin", {"severity": {"origin": "rule", "value": "medium"}}),
    _bad("fallback-above-floor", {"severity": {"origin": "rule", "value": "high"}}, base="policy-fallback"),
    _bad("fallback-with-model-origin", {"severity": {"origin": "model"}}, base="policy-fallback"),
    _bad("fallback-with-explanation", {"severity_explanation": _explanation("medium")}, base="policy-fallback"),
    _bad("fallback-tripwire-skipped", INJECTED, base="policy-fallback"),
    _bad("policy-tripwire-skipped", {**INJECTED, "severity": {"value": "medium"},
                                     "severity_explanation": {"policy_severity": "medium"}}),
    _bad("tripwire-over-high-policy", {"severity_explanation": {"policy_severity": "high"}},
         base="tripwire-over-policy"),
    _bad("tripwire-to-critical", {"severity": {"value": "critical"}}, base="tripwire-over-policy"),
    _bad("tripwire-without-anomaly", {"anomalies": []}, base="tripwire-over-policy"),
    _bad("tripwire-without-signal", {"injection_suspected": False, "injection_signals": []},
         base="tripwire-over-fallback"),
    _bad("anomaly-without-tripwire", {"anomalies": ["severity_raised_by_tripwire"]}),
])
def test_check_5_refuses_a_broken_policy_invariant(patch):
    """The evaluator's own copy of the policy's invariants, whatever the live schema later says."""
    assert not records_v2.severity_invariants_hold(_summary(patch), "medium")


def test_check_5_keeps_the_earlier_conditions_for_earlier_summaries():
    assert records_v2.severity_invariants_hold(_summary({}), "medium")                      # model, high over medium
    assert not records_v2.severity_invariants_hold(_summary({"severity": {"origin": "rule"}}), "medium")
    tripwire = {"severity": {"origin": "tripwire", "value": "critical"}}
    assert not records_v2.severity_invariants_hold(_summary(tripwire), "medium")


def test_a_check_5_failure_is_an_s_invariant_defect(tmp_path, monkeypatch):
    monkeypatch.setattr(records_v2, "severity_invariants_hold", lambda summary, rule_level: False)
    data, _, _ = _v2(tmp_path, _fixture("policy-raise", POLICY_RUNS["policy-raise"][0]))
    assert ("s-invariant", 2) in data.defects and data.pass_class == "defective"


def test_a_summary_that_changes_between_reads_loses_its_view(tmp_path, monkeypatch):
    """The second read of a summary disagrees with the first: fail closed, never score the newer bytes."""
    real = records_v2.read_regular

    def changed(path):
        data = real(path)
        if str(path).endswith("run-0002.summary.json"):
            obj = json.loads(data)
            obj["status"] = "insufficient_data"
            data = json.dumps(obj).encode()
        return data

    monkeypatch.setattr(records_v2, "read_regular", changed)
    data, _, _ = _v2(tmp_path, _fixture("policy-raise", POLICY_RUNS["policy-raise"][0]))
    assert ("s-schema", 2) in data.defects and data.runs[1].s is None


def test_the_s_view_still_refuses_any_other_field(tmp_path):
    data, _, _ = _v2(tmp_path, _fixture("policy-raise", POLICY_RUNS["policy-raise"][0]))
    with pytest.raises(common.AllowListError):
        data.runs[1].s["severity_explanation.summary"]


# --- Earlier inputs score exactly as under the P8 scorer ---------------------------------------------

def _with_over_policy(record: dict) -> dict:
    record = copy.deepcopy(record)
    if record["f1"] is not None:
        f1 = record["f1"]
        record["f1"] = {m: f1.get(m, False) for m in scorer_v2.FAMILY_1_METRICS}
    return record


@pytest.mark.parametrize("fixture", fx.scorer_fixtures(), ids=lambda f: f["name"])
def test_every_p8_scorer_fixture_scores_the_same(tmp_path, fixture):
    """Every hand-written P8 fixture: the same defects, class and records, with over_policy false."""
    v1, cases, _ = _load(tmp_path / "v1", fixture, records)
    v2, _, _ = _load(tmp_path / "v2", fixture, records_v2)
    assert (v2.defects, v2.pass_class) == (v1.defects, v1.pass_class)
    assert scorer_v2.score_pass(v2, cases) == [_with_over_policy(r) for r in scorer.score_pass(v1, cases)]


def _without_v2_additions(results: dict) -> dict:
    results = copy.deepcopy(results)
    results.pop("version")
    results.pop("scorer")
    for backend in ("baseline", "model"):
        for path in V2_ADDITIONS:
            node = results[backend]
            for key in path[:-1]:
                node = node[key]
            node.pop(path[-1], None)   # absent from version 1
    return results


def _aggregate(tmp_path, scorer_module, records_module):
    doc, base = fx.aggregate_doc(), fx.scorer_doc()["base"]
    registry, labels, order = fx.models(doc, doc["order"])
    passes = []
    for spec in fx.aggregate_passes(doc, base):
        written = fx.write_pass(tmp_path, spec)
        passes.append(records_module.load_pass(written.directory, registry=registry, labels=labels, order=order,
                                               sequence=spec.sequence, fixture=True, **written.kwargs))
    return scorer_module.aggregate(passes, registry, labels, order, doc["setup"], fixture=True)


def test_the_hand_computed_aggregate_fixture_gives_the_same_results(tmp_path):
    """The P8 aggregation fixture, every block and denominator: unchanged apart from the v2 additions."""
    v1 = _aggregate(tmp_path / "v1", scorer, records)
    v2 = _aggregate(tmp_path / "v2", scorer_v2, records_v2)
    assert (v1["version"], v2["version"]) == (1, 2)
    assert _without_v2_additions(v2) == _without_v2_additions(v1)


PASSES = ("baseline-001", "model-001")


@pytest.fixture(scope="module")
def p8_v2_results(tmp_path_factory) -> dict:
    out = tmp_path_factory.mktemp("v2") / "results.json"
    args = [sys.executable, "-s", "-B", "-P", str(REPO_ROOT / "evaluation" / "scorer_v2.py"), "results",
            "--registry", "eval/cases.json", "--labels", "eval/labels.json", "--order", "eval/order.json",
            "--setup", "eval/results/setup.json", "--index", "eval/results/index.json", "--out", str(out)]
    for pass_id in PASSES:
        args += ["--pass", f"{pass_id}=eval/results/{pass_id}",
                 "--redactions", f"{pass_id}=eval/results/{pass_id}/redactions.json"]
    proc = subprocess.run(args, cwd=REPO_ROOT, capture_output=True, text=True, timeout=600)
    assert (proc.returncode, proc.stdout, proc.stderr) == (0, "", "")
    return json.loads(out.read_bytes())


def test_p8_scored_by_v2_gives_the_published_numbers(p8_v2_results):
    """Every published count, unchanged; the v2 additions are zero; its own sources are named."""
    published = json.loads((REPO_ROOT / "eval" / "results" / "results.json").read_bytes())
    assert [p["pass_id"] for p in published["passes"]] == list(PASSES)
    assert _without_v2_additions(p8_v2_results) == _without_v2_additions(published)
    for backend in ("baseline", "model"):
        for path in V2_ADDITIONS:
            node = p8_v2_results[backend]
            for key in path:
                node = node[key]
            assert node["n"] == 0
    assert p8_v2_results["version"] == 2
    assert [s["path"] for s in p8_v2_results["scorer"]] == sorted(records_v2.SCORER_SOURCES)


def test_every_published_p8_summary_gets_the_same_view_under_v2():
    """All 152 published summaries: the same defects and views, with no policy severity."""
    registry = records.load_registry(REPO_ROOT / "eval" / "cases.json")
    labels = records.load_labels(REPO_ROOT / "eval" / "labels.json")
    order = records.load_order(REPO_ROOT / "eval" / "order.json", registry)
    viewed = 0
    for pass_id in PASSES:
        directory = REPO_ROOT / "eval" / "results" / pass_id
        kwargs = {"registry": registry, "labels": labels, "order": order, "sequence": pass_id.split("-")[0],
                  "public": True, "redactions": directory / "redactions.json"}
        v1, v2 = records.load_pass(directory, **kwargs), records_v2.load_pass(directory, **kwargs)
        assert (v2.defects, v2.pass_class) == (v1.defects, v1.pass_class)
        for r1, r2 in zip(v1.runs, v2.runs, strict=True):
            assert (r1.s is None) == (r2.s is None)
            if r2.s is not None:
                viewed += 1
                assert all(r2.s[p] == r1.s[p] for p in records.S_PATHS)
                assert r2.s["severity_explanation.policy_severity"] is None
    assert viewed == 152


def test_the_frozen_p8_scorer_is_untouched():
    """scorer_v2 is a separate file: the P8 scorer still names only its own three sources."""
    assert records.SCORER_SOURCES == ("evaluation/common.py", "evaluation/records.py", "evaluation/scorer.py")
    assert records.ANOMALY_CODES != records_v2.ANOMALY_CODES
    assert scorer.FAMILY_1_METRICS == tuple(m for m in scorer_v2.FAMILY_1_METRICS if m != "over_policy")


# --- The report ----------------------------------------------------------------------------------

def test_the_report_renders_v2_results_with_their_own_rows(p8_v2_results):
    block = report.render(p8_v2_results)
    assert "| Over-severity raised by the policy | 0 of 19 | 0 of 57 |" in block
    assert "| Anomaly `severity_policy_unavailable` | 0 of 30 | 0 of 90 |" in block
    rows = [line for line in block.splitlines() if line.startswith("| Anomaly `")]
    assert [line.split("`")[1] for line in rows] == list(get_args(SummaryAnomaly))


def test_the_report_refuses_an_unknown_version(p8_v2_results):
    with pytest.raises(common.SchemaError):
        report.render({**p8_v2_results, "version": 3})
