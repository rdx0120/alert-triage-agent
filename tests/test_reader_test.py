"""The reader test for severity explanations (DD-038)."""

import json
from collections import Counter

import pytest

from explain_doubles import StandInModel
from test_severity_policy import CASES, case_record
from evaluation.common import EvaluationError, canonical_dumps, sha256_hex
from evaluation.explanation_scoring import ScoringError
from evaluation.reader_test import (
    LockError, Material, answer_template, arm_for, assign_lists, build_comprehension_packet,
    build_factual_review_packet, build_preference_packet, choose_repeat, comprehension_text, expected_answers,
    lock, render_record, score_comprehension, score_preference, verify_lock,
)
from triage.explanation import explain_with_model, render_explanation, template_explanation

SEED = "0" * 64
K = 5
NAMES = list(CASES)


def _groups():
    return {name: f"group-{i % 4}" for i, name in enumerate(NAMES)}


def _material(attempt_modes=None, drop=()):
    """attempt_modes: (alert, repeat) -> stand-in mode; drop: planned attempts that never ran."""
    attempt_modes = attempt_modes or {}
    records = {name: case_record(name)[0] for name in NAMES}
    templates = {name: template_explanation(records[name]) for name in NAMES}
    attempts = {(name, r): explain_with_model(records[name], StandInModel(attempt_modes.get((name, r), "good")))
                for name in NAMES for r in range(1, K + 1) if (name, r) not in drop}
    return Material(records, templates, attempts, assign_lists(_groups(), SEED), SEED, K)


@pytest.fixture
def m():
    return _material()


# --- Comprehension answers that a reader who is always right would give ---------------

def _completed(packet, key):
    doc = answer_template(packet)
    if packet["stage"] == "comprehension":
        doc["answers"] = {item: entry["expected"] for item, entry in key["items"].items()}
    else:
        doc["answers"] = {item: {"choice": "left", "reason": "Clearer about the cap."} for item in key["items"]}
    return doc


def _write(tmp_path, name, doc):
    path = tmp_path / f"{name}.json"
    path.write_bytes(canonical_dumps(doc))
    return path


def _locked_comprehension(m, tmp_path, reader=1):
    packet, key = build_comprehension_packet(m, reader)
    answers = _write(tmp_path, f"comprehension-{reader}", _completed(packet, key))
    lock_path = tmp_path / f"comprehension-{reader}.lock"
    lock(packet, answers, lock_path)
    return answers, lock_path


def _locked_preference(m, tmp_path, comprehension, reader=1):
    packet, key = build_preference_packet(m, reader, comprehension)
    answers = _write(tmp_path, f"preference-{reader}", _completed(packet, key))
    lock_path = tmp_path / f"preference-{reader}.lock"
    lock(packet, answers, lock_path)
    return answers, lock_path


# --- Assignment ------------------------------------------------------------------------

def test_lists_are_balanced_within_each_group_and_overall():
    groups = _groups()
    lists = assign_lists(groups, SEED)
    for group in set(groups.values()):
        counts = Counter(lists[a] for a, g in groups.items() if g == group)
        assert abs(counts["A"] - counts["B"]) <= 1
    total = Counter(lists.values())
    assert abs(total["A"] - total["B"]) <= 1
    assert assign_lists(groups, SEED) == lists


def test_the_two_readers_see_opposite_versions_of_every_alert():
    for name in assign_lists(_groups(), SEED).values():
        assert {arm_for(name, 1), arm_for(name, 2)} == {"template", "model"}


def test_the_model_repeat_is_chosen_by_the_seed():
    picks = [choose_repeat(a, SEED, K) for a in NAMES]
    assert set(picks) <= set(range(1, K + 1)) and len(set(picks)) > 1
    assert picks == [choose_repeat(a, SEED, K) for a in NAMES]


def test_the_answer_key_asks_qualifying_and_levels_separately():
    capped, _ = case_record("two raises hit the cap")
    assert expected_answers(capped) == {
        "qualifying": ["asset", "kev"], "levels_applied": 1,
        "sources": {"asset": capped.factor("asset").evidence_ids, "kev": capped.factor("kev").evidence_ids},
        "missing": {}}
    no_host, _ = case_record("no host, no CVE")
    assert expected_answers(no_host) == {"qualifying": [], "levels_applied": 0, "sources": {},
                                         "missing": {"asset": "no_host_on_alert"}}


# --- What each stage shows ----------------------------------------------------------------

def test_the_comprehension_header_hides_the_rule_level_and_keeps_the_explanation_whole(m):
    packet, key = build_comprehension_packet(m, 1)
    for item in packet["items"]:
        entry = key["items"][item["item"]]
        record = m.records[entry["alert"]]
        header, body = item["text"].split("\n", 1)
        assert header == f"Final severity: {record.final_severity}"
        assert "rule level" not in header.lower()
        shown = m.templates[entry["alert"]] if entry["arm"] == "template" else \
            m.attempts[(entry["alert"], entry["repeat"])].explanation
        assert body == render_explanation(shown)


def test_the_comprehension_packet_hides_the_arm_and_shows_each_alert_once(m):
    packet, key = build_comprehension_packet(m, 1)
    assert len(packet["items"]) == len(NAMES)
    assert all(set(item) == {"item", "text"} for item in packet["items"])
    text = json.dumps(packet)
    assert "template" not in text and "model" not in text
    assert sorted(e["alert"] for e in key["items"].values()) == sorted(NAMES)


def test_preference_shows_the_shared_record_beside_both_explanations_with_arms_hidden(m, tmp_path):
    packet, key = build_preference_packet(m, 1, _locked_comprehension(m, tmp_path))
    assert packet["choices"] == ["left", "right", "tie"] and "one-line reason" in packet["instructions"]
    for item in packet["items"]:
        assert set(item) == {"item", "severity_record", "left", "right"}
        entry = key["items"][item["item"]]
        record = m.records[entry["alert"]]
        assert item["severity_record"] == render_record(record)
        assert item["severity_record"].startswith(f"Rule level: {record.rule_level}\n")
        texts = {"template": render_explanation(m.templates[entry["alert"]]),
                 "model": render_explanation(m.attempts[(entry["alert"], entry["repeat"])].explanation)}
        other = "model" if entry["left"] == "template" else "template"
        assert (item["left"], item["right"]) == (texts[entry["left"]], texts[other])
    assert {e["left"] for e in key["items"].values()} == {"template", "model"}
    dumped = json.dumps(packet)
    assert "template" not in dumped and "model" not in dumped


def test_the_record_view_separates_qualifying_from_applied_and_missing_from_negative():
    capped, _ = case_record("two raises hit the cap")
    view = render_record(capped)
    assert "Factors qualifying for a raise: 2; levels applied after the cap: 1; capped at critical: yes" in view
    assert view.count("changes the final level on its own: no") == 2
    unknown, _ = case_record("unknown host below critical")
    assert "Asset: missing (host_not_in_inventory);" in render_record(unknown)
    assert "Severity may be understated: yes" in render_record(unknown)


# --- Locks check completion and the packet they answer --------------------------------------

def test_an_empty_or_blank_answer_file_cannot_be_locked(m, tmp_path):
    packet, _ = build_comprehension_packet(m, 1)
    for name, doc in (("empty", {}), ("blank", answer_template(packet))):
        with pytest.raises(LockError):
            lock(packet, _write(tmp_path, name, doc), tmp_path / f"{name}.lock")
        assert not (tmp_path / f"{name}.lock").exists()


def test_a_completed_file_from_another_packet_cannot_be_locked(m, tmp_path):
    packet_1, _ = build_comprehension_packet(m, 1)
    packet_2, key_2 = build_comprehension_packet(m, 2)
    other_reader = _write(tmp_path, "reader-2", _completed(packet_2, key_2))
    with pytest.raises(LockError):
        lock(packet_1, other_reader, tmp_path / "a.lock")
    reseeded = Material(m.records, m.templates, m.attempts, m.lists, "1" * 64, K)
    packet_s, key_s = build_comprehension_packet(reseeded, 1)
    other_seed = _write(tmp_path, "other-seed", _completed(packet_s, key_s))
    with pytest.raises(LockError):
        lock(packet_1, other_seed, tmp_path / "b.lock")


def test_a_hand_written_lock_over_bad_answers_does_not_open_the_next_stage(m, tmp_path):
    # Regression: a lock once hashed whatever answer file it was given.
    packet_1, _ = build_comprehension_packet(m, 1)
    packet_2, key_2 = build_comprehension_packet(m, 2)
    for name, doc in (("empty", {}), ("other-packet", _completed(packet_2, key_2))):
        answers = _write(tmp_path, name, doc)
        forged = tmp_path / f"{name}.lock"
        forged.write_bytes(canonical_dumps({"version": 1, "stage": "comprehension", "reader": 1,
                                            "packet_sha256": sha256_hex(canonical_dumps(packet_1)),
                                            "answers_sha256": sha256_hex(answers.read_bytes())}))
        with pytest.raises(LockError):
            build_preference_packet(m, 1, (answers, forged))


@pytest.mark.parametrize("damage", [
    lambda doc: doc["answers"].pop(next(iter(doc["answers"]))),                       # an item left out
    lambda doc: doc["answers"][next(iter(doc["answers"]))].pop("levels_applied"),       # a question left out
    lambda doc: doc["answers"][next(iter(doc["answers"]))].update(levels_applied=True),  # not a level
    lambda doc: doc["answers"][next(iter(doc["answers"]))].update(missing={"asset": "low value"}),
    lambda doc: doc.update(reader=2),
    lambda doc: doc.update(stage="preference"),
])
def test_an_incomplete_or_mislabelled_comprehension_file_cannot_be_locked(m, tmp_path, damage):
    packet, key = build_comprehension_packet(m, 1)
    doc = _completed(packet, key)
    damage(doc)
    with pytest.raises(LockError):
        lock(packet, _write(tmp_path, "answers", doc), tmp_path / "answers.lock")


@pytest.mark.parametrize("reason", ["", "   ", "first line\nsecond line", "x" * 201])
def test_a_preference_choice_needs_a_one_line_reason(m, tmp_path, reason):
    packet, key = build_preference_packet(m, 1, _locked_comprehension(m, tmp_path))
    doc = _completed(packet, key)
    doc["answers"][next(iter(doc["answers"]))]["reason"] = reason
    with pytest.raises(LockError):
        lock(packet, _write(tmp_path, "pref", doc), tmp_path / "pref.lock")


def test_answers_changed_after_locking_do_not_open_the_next_stage(m, tmp_path):
    answers, lock_path = _locked_comprehension(m, tmp_path)
    doc = json.loads(answers.read_text())
    first = next(iter(doc["answers"]))
    doc["answers"][first]["levels_applied"] = (doc["answers"][first]["levels_applied"] + 1) % 3
    answers.write_bytes(canonical_dumps(doc))
    with pytest.raises(LockError):
        build_preference_packet(m, 1, (answers, lock_path))


def test_a_lock_is_never_replaced(m, tmp_path):
    answers, lock_path = _locked_comprehension(m, tmp_path)
    with pytest.raises(EvaluationError):
        lock(build_comprehension_packet(m, 1)[0], answers, lock_path)


def test_one_readers_lock_does_not_open_another_readers_stage(m, tmp_path):
    with pytest.raises(LockError):
        build_preference_packet(m, 2, _locked_comprehension(m, tmp_path, reader=1))


def test_a_complete_locked_file_opens_the_next_stage(m, tmp_path):
    comprehension = _locked_comprehension(m, tmp_path)
    packet, _ = build_preference_packet(m, 1, comprehension)
    verify_lock(build_comprehension_packet(m, 1)[0], *comprehension)
    assert packet["stage"] == "preference"


# --- Scores --------------------------------------------------------------------------------

def test_a_failed_model_draft_is_shown_as_the_template_and_marked_as_a_fallback():
    base = _material()
    model_alert = next(a for a in NAMES if arm_for(base.lists[a], 1) == "model")
    m = _material({(model_alert, choose_repeat(model_alert, SEED, K)): "invalid_json"})
    packet, key = build_comprehension_packet(m, 1)
    item, entry = next((i, e) for i, e in key["items"].items() if e["alert"] == model_alert)
    assert entry["fallback"] and entry["arm"] == "model"
    shown = next(p["text"] for p in packet["items"] if p["item"] == item)
    assert shown == comprehension_text(m.records[model_alert], m.templates[model_alert])

    scored = score_comprehension(key, _completed(packet, key))     # a reader who is always right
    model = scored["by_arm"]["model"]
    assert model["qualifying"] == model["items"] - 1                # no credit for the fallback
    assert scored["model_fallback_items"]["items"] == 1
    assert scored["model_fallback_items"]["qualifying"] == 1        # reported separately


def test_scoring_refuses_answers_that_could_not_be_locked(m):
    packet, key = build_comprehension_packet(m, 1)
    with pytest.raises(ScoringError):
        score_comprehension(key, answer_template(packet))


def test_preference_counts_ties_and_fallbacks_against_the_model_and_keeps_the_reasons(tmp_path):
    failed = NAMES[0]
    m = _material({(failed, choose_repeat(failed, SEED, K)): "backend_error"})
    packet, key = build_preference_packet(m, 1, _locked_comprehension(m, tmp_path))
    assert key["fallback_alerts"] == [failed] and len(packet["items"]) == len(NAMES) - 1
    doc = answer_template(packet)
    items = list(key["items"].items())
    doc["answers"] = {i: {"choice": "left" if e["left"] == "model" else "right", "reason": "Names the cap."}
                      for i, e in items}
    doc["answers"][items[0][0]] = {"choice": "tie", "reason": "Equally clear."}
    result = score_preference(key, doc, threshold=len(NAMES) - 2, readers=1)
    assert result["model_preferred"] == {"n": len(NAMES) - 2, "of": len(NAMES)}
    assert (result["ties"], result["model_fallbacks"], result["meets_threshold"]) == (1, 1, True)
    assert result["reasons"]["tie"] == ["Equally clear."] and len(result["reasons"]["model"]) == len(NAMES) - 2
    assert result["label"] == "pilot judgment of one reviewer"
    assert not score_preference(key, doc, threshold=len(NAMES) - 1, readers=2)["meets_threshold"]


# --- Factual review -------------------------------------------------------------------------

def test_the_factual_review_waits_for_both_complete_locked_stages(m, tmp_path):
    comprehension = _locked_comprehension(m, tmp_path)
    with pytest.raises(LockError):
        build_factual_review_packet(m, {})
    with pytest.raises(LockError):
        build_factual_review_packet(m, {1: {"comprehension": comprehension}})
    blank = _write(tmp_path, "blank-preference", answer_template(build_preference_packet(m, 1, comprehension)[0]))
    with pytest.raises(LockError):
        build_factual_review_packet(m, {1: {"comprehension": comprehension,
                                            "preference": (blank, tmp_path / "missing.lock")}})
    preference = _locked_preference(m, tmp_path, comprehension)
    packet = build_factual_review_packet(m, {1: {"comprehension": comprehension, "preference": preference}})
    assert packet["planned_attempts"] == len(NAMES) * K == packet["reviewable"]
    assert all(e["unsupported_claims"] is None for e in packet["entries"])


def test_a_missing_planned_repeat_is_counted_and_the_totals_add_up(tmp_path):
    absent = (NAMES[2], 4)
    m = _material({(NAMES[0], 1): "schema"}, drop=[absent])
    comprehension = _locked_comprehension(m, tmp_path)
    preference = _locked_preference(m, tmp_path, comprehension)
    packet = build_factual_review_packet(m, {1: {"comprehension": comprehension, "preference": preference}})
    assert packet["planned_attempts"] == len(NAMES) * K
    assert packet["no_reviewable_output"] == {"n": 2, "by_kind": {"not_run": 1, "schema": 1}}
    assert packet["reviewable"] == len(packet["entries"]) == len(NAMES) * K - 2
    assert packet["reviewable"] + packet["no_reviewable_output"]["n"] == packet["planned_attempts"]
    assert absent not in {(e["alert"], e["repeat"]) for e in packet["entries"]}
