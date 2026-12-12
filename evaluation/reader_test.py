"""The reader test for severity explanations (DD-038). Development prototype.

Order, and why:
  1. Comprehension. A reader sees one explanation per alert, never both
     versions of the same alert, under a header that gives only the final
     severity (the rule level would give away how many levels were applied).
     Lists A and B are balanced within each case group; reader 1 sees the
     template for list A and the model for list B, reader 2 the reverse.
  2. Preference. Both versions side by side beside the shared severity
     record, left and right randomized, arm names hidden; the reader picks
     left, right or tie and gives a one-line reason.
  3. Factual review of every planned model attempt against its evidence.

Each stage opens only when the reader's answers to every earlier stage are
locked. A lock binds one reader's answers to the exact packet that reader
saw: it records the packet's SHA-256, the stage, the reader and the answers'
SHA-256, and is written only for a complete answer file naming the same
packet, stage and reader. A later stage rebuilds that reader's earlier
packets from the Material it is given and requires an exact match, so a
blank file, a partly filled one, a completed file from another packet or
reader, or answers changed after locking cannot open it.

A lock does not fix the Material. It shows that the answers belong to the
packet built from the inputs supplied, not that those inputs are the
experiment's registered ones; the freeze before a held-out run covers the
full experiment inputs.

When the selected model attempt failed, comprehension shows the template as a
fallback. The key records it, and the model gets no credit for it: the item
stays in the model arm's denominator and is never scored as correct. In
preference, that pair is not shown and counts against the model.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from pathlib import Path
from typing import get_args

from triage.explanation import Explanation, ModelAttempt, render_explanation
from triage.severity_policy import Factor, FactorReason, SeverityRecord

from .common import EvaluationError, canonical_dumps, read_regular, sha256_hex, strict_loads, write_new_file
from .explanation_scoring import ScoringError, check_explanation

ARMS = ("template", "model")
FACTORS = ("asset", "kev")
QUESTIONS = ("qualifying", "levels_applied", "sources", "missing")
MISSING_REASONS = tuple(r for r in get_args(FactorReason) if r != "no_cve_on_alert")
CHOICES = ("left", "right", "tie")
REASON_MAX_CHARS = 200

COMPREHENSION_QUESTIONS = [
    {"id": "qualifying", "ask": "Which factors qualify for a raise?",
     "answer": "a list from: asset, kev (empty if none)"},
    {"id": "levels_applied", "ask": "How many levels were actually applied to the severity, after the cap at critical?",
     "answer": "0, 1 or 2"},
    {"id": "sources", "ask": "For each factor that qualifies, which evidence IDs support it?",
     "answer": "factor -> list of evidence IDs (empty if none qualifies)"},
    {"id": "missing", "ask": "Which factors could not be established, and why?",
     "answer": "factor -> one of: " + ", ".join(MISSING_REASONS) + " (empty if none)"},
]
PREFERENCE_INSTRUCTIONS = (
    "Both explanations describe the same severity record. Choose the one you would rather "
    f"have during triage: left, right or tie. Give a one-line reason of at most {REASON_MAX_CHARS} characters.")


class LockError(EvaluationError):
    """A stage was opened before complete answers to the earlier ones were locked."""


def _digest(seed: str, *parts: object) -> str:
    return hashlib.sha256("|".join([seed, *map(str, parts)]).encode("utf-8")).hexdigest()


def choose_repeat(alert: str, seed: str, k: int) -> int:
    return 1 + int(_digest(seed, "repeat", alert), 16) % k


def assign_lists(groups: dict[str, str], seed: str) -> dict[str, str]:
    """alert -> "A" or "B", alternating within each group in a seeded order.

    The starting list alternates from group to group, so odd-sized groups do
    not all favour the same list.
    """
    out: dict[str, str] = {}
    start = 0
    for group in sorted(set(groups.values())):
        alerts = sorted((a for a, g in groups.items() if g == group), key=lambda a: _digest(seed, "list", a))
        for i, alert in enumerate(alerts):
            out[alert] = "AB"[(i + start) % 2]
        start += len(alerts) % 2
    return out


def arm_for(list_name: str, reader: int) -> str:
    """Reader 1 sees the template for list A; reader 2 the reverse."""
    if reader not in (1, 2):
        raise ValueError("reader must be 1 or 2")
    return "template" if (list_name == "A") == (reader == 1) else "model"


@dataclass(frozen=True)
class Material:
    """Everything the packets are built from. Same material, same packets."""
    records: dict[str, SeverityRecord]
    templates: dict[str, Explanation]
    attempts: dict[tuple[str, int], ModelAttempt]
    lists: dict[str, str]
    seed: str
    k: int

    def planned(self) -> list[tuple[str, int]]:
        return [(alert, r) for alert in sorted(self.records) for r in range(1, self.k + 1)]

    def selected(self, alert: str) -> tuple[int, ModelAttempt | None]:
        repeat = choose_repeat(alert, self.seed, self.k)
        return repeat, self.attempts.get((alert, repeat))


def _reviewable(attempt: ModelAttempt | None) -> bool:
    return attempt is not None and attempt.outcome == "reviewable"


def expected_answers(record: SeverityRecord) -> dict:
    """The answer key, from the record alone."""
    qualifying = [f for f in record.factors if f.status == "qualifies"]
    return {
        "qualifying": sorted(f.factor for f in qualifying),
        "levels_applied": record.levels_applied,
        "sources": {f.factor: sorted(f.evidence_ids) for f in qualifying},
        "missing": {f.factor: f.reason for f in record.factors if f.status == "missing"},
    }


# --- What each stage shows ----------------------------------------------------------

def _factor_line(f: Factor) -> str:
    label = "Asset" if f.factor == "asset" else "KEV"
    status = f.status.replace("_", " ")
    parts = [f"{status} ({f.reason})" if f.reason else status]
    if f.asset is not None:
        parts.append(f"{f.asset.host}, criticality {f.asset.criticality}, exposure {f.asset.exposure}")
    if f.kev_catalog_version is not None:
        parts.append(f"catalog {f.kev_catalog_version}")
    for cve in f.cves:
        if cve.lookup == "ok":
            parts.append(f"{cve.cve} {'in KEV' if cve.in_kev else 'not in KEV'}")
        else:
            parts.append(f"a CVE lookup ended {cve.lookup} ({cve.evidence_id})")
    if f.status == "qualifies":
        parts.append(f"changes the final level on its own: {'yes' if f.changes_final_level else 'no'}")
    parts.append("evidence: " + (", ".join(f.evidence_ids) if f.evidence_ids else "none"))
    return f"{label}: " + "; ".join(parts)


def render_record(record: SeverityRecord) -> str:
    """The shared severity record as plain text, identical for both explanations."""
    yes = {True: "yes", False: "no"}
    lines = [
        f"Rule level: {record.rule_level}",
        f"Final severity: {record.final_severity}",
        f"Factors qualifying for a raise: {record.raises_qualifying}; levels applied after the cap: "
        f"{record.levels_applied}; capped at critical: {yes[record.cap_applied]}",
        f"Severity may be understated: {yes[record.may_be_understated]}",
    ]
    lines += [_factor_line(f) for f in record.factors]
    return "\n".join(lines) + "\n"


def comprehension_text(record: SeverityRecord, explanation: Explanation) -> str:
    # The header names only the final severity; the explanation keeps its own words.
    return f"Final severity: {record.final_severity}\n" + render_explanation(explanation)


# --- Packets ------------------------------------------------------------------------

def packet_sha256(packet: dict) -> str:
    return sha256_hex(canonical_dumps(packet))


def build_comprehension_packet(m: Material, reader: int) -> tuple[dict, dict]:
    """The reader's packet (no arms, no answers) and the key kept from the reader."""
    items, key_items = [], {}
    for alert in sorted(m.records, key=lambda a: _digest(m.seed, "order", reader, a)):
        arm = arm_for(m.lists[alert], reader)
        repeat, attempt = m.selected(alert) if arm == "model" else (None, None)
        if arm == "model" and _reviewable(attempt):
            shown, fallback = attempt.explanation, False
        else:
            shown, fallback = m.templates[alert], arm == "model"
        item = "i" + _digest(m.seed, "item", reader, alert)[:12]
        items.append({"item": item, "text": comprehension_text(m.records[alert], shown)})
        key_items[item] = {"alert": alert, "arm": arm, "repeat": repeat, "fallback": fallback,
                           "expected": expected_answers(m.records[alert])}
    packet = {"version": 1, "stage": "comprehension", "reader": reader, "questions": COMPREHENSION_QUESTIONS,
              "items": items}
    key = {"version": 1, "stage": "comprehension", "reader": reader, "packet_sha256": packet_sha256(packet),
           "items": key_items}
    return packet, key


def build_preference_packet(m: Material, reader: int, comprehension: tuple[Path, Path]) -> tuple[dict, dict]:
    """Opens only when this reader's comprehension answers are complete and locked."""
    verify_lock(build_comprehension_packet(m, reader)[0], *comprehension)
    items, key_items, fallback = [], {}, []
    for alert in sorted(m.records, key=lambda a: _digest(m.seed, "pair-order", reader, a)):
        repeat, attempt = m.selected(alert)
        if not _reviewable(attempt):
            fallback.append(alert)
            continue
        texts = {"template": render_explanation(m.templates[alert]), "model": render_explanation(attempt.explanation)}
        left, right = (("model", "template") if int(_digest(m.seed, "side", reader, alert), 16) % 2 == 0
                       else ("template", "model"))
        item = "p" + _digest(m.seed, "pair", reader, alert)[:12]
        items.append({"item": item, "severity_record": render_record(m.records[alert]),
                      "left": texts[left], "right": texts[right]})
        key_items[item] = {"alert": alert, "repeat": repeat, "left": left}
    packet = {"version": 1, "stage": "preference", "reader": reader, "instructions": PREFERENCE_INSTRUCTIONS,
              "choices": list(CHOICES), "items": items}
    key = {"version": 1, "stage": "preference", "reader": reader, "packet_sha256": packet_sha256(packet),
           "items": key_items, "fallback_alerts": sorted(fallback)}
    return packet, key


def build_factual_review_packet(m: Material, locks: dict[int, dict[str, tuple[Path, Path]]]) -> dict:
    """Every planned model attempt, for the full unsupported-claim review.

    Opens only when each named reader has locked complete comprehension and
    preference answers. A planned attempt that is absent or produced no
    reviewable output is counted, by kind, so the totals add up to the plan.
    """
    if not locks:
        raise LockError("factual review: no locked answers")
    for reader, stages in sorted(locks.items()):
        if set(stages) != {"comprehension", "preference"}:
            raise LockError("factual review: each reader needs locked comprehension and preference answers")
        packet, _ = build_preference_packet(m, reader, stages["comprehension"])
        verify_lock(packet, *stages["preference"])
    if set(m.attempts) - set(m.planned()):
        raise ScoringError("an attempt is outside the planned alerts and repeats")
    entries, no_output = [], {}
    for alert, repeat in m.planned():
        attempt = m.attempts.get((alert, repeat))
        if not _reviewable(attempt):
            kind = "not_run" if attempt is None else attempt.failure
            no_output[kind] = no_output.get(kind, 0) + 1
            continue
        findings = check_explanation(m.records[alert], attempt.explanation)
        entries.append({
            "alert": alert, "repeat": repeat,
            "severity_record": render_record(m.records[alert]),
            "explanation": render_explanation(attempt.explanation),
            "mechanical": {"structured_mismatches": list(findings.structured_mismatches),
                           "citation_errors": [f"{e.where}: {e.kind} {e.evidence_id}" for e in findings.citation_errors]},
            "review_flags": list(findings.review_flags),
            "unsupported_claims": None,
        })
    return {"version": 1, "stage": "factual_review", "planned_attempts": len(m.planned()),
            "reviewable": len(entries),
            "no_reviewable_output": {"n": sum(no_output.values()), "by_kind": dict(sorted(no_output.items()))},
            "entries": entries}


# --- Answers and locks ----------------------------------------------------------------

def answer_template(packet: dict) -> dict:
    """A blank answer file for a packet. Left blank, it cannot be locked."""
    return {"version": 1, "stage": packet["stage"], "reader": packet["reader"],
            "packet_sha256": packet_sha256(packet), "answers": {i["item"]: None for i in packet["items"]}}


def _comprehension_answer_ok(answer) -> bool:
    if not isinstance(answer, dict) or set(answer) != set(QUESTIONS):
        return False
    qualifying, levels, sources, missing = (answer[q] for q in QUESTIONS)
    return (isinstance(qualifying, list) and all(f in FACTORS for f in qualifying)
            and len(set(qualifying)) == len(qualifying)
            and type(levels) is int and 0 <= levels <= 2
            and isinstance(sources, dict) and set(sources) <= set(FACTORS)
            and all(isinstance(ids, list) and all(isinstance(i, str) for i in ids) for ids in sources.values())
            and isinstance(missing, dict) and set(missing) <= set(FACTORS)
            and all(r in MISSING_REASONS for r in missing.values()))


def _preference_answer_ok(answer) -> bool:
    if not isinstance(answer, dict) or set(answer) != {"choice", "reason"}:
        return False
    reason = answer["reason"]
    return (answer["choice"] in CHOICES and isinstance(reason, str) and reason.strip() != ""
            and len(reason) <= REASON_MAX_CHARS and "\n" not in reason and "\r" not in reason)


_ANSWER_OK = {"comprehension": _comprehension_answer_ok, "preference": _preference_answer_ok}


def _answer_problems(stage: str, reader: int, sha: str, items: set[str], doc) -> list[str]:
    """Why an answer file does not completely answer this packet. Never quotes an answer."""
    if not isinstance(doc, dict) or set(doc) != {"version", "stage", "reader", "packet_sha256", "answers"}:
        return ["the answer file does not have the answer-file fields"]
    problems = []
    if doc["stage"] != stage:
        problems.append("the answers are for another stage")
    if doc["reader"] != reader:
        problems.append("the answers are from another reader")
    if doc["packet_sha256"] != sha:
        problems.append("the answers are for another packet")
    answers = doc["answers"]
    if not isinstance(answers, dict) or set(answers) != items:
        problems.append("the answers do not cover exactly the packet's items")
    else:
        incomplete = sum(not _ANSWER_OK[stage](a) for a in answers.values())
        if incomplete:
            problems.append(f"{incomplete} of {len(items)} items are unanswered or incomplete")
    return problems


def _packet_problems(packet: dict, doc) -> list[str]:
    return _answer_problems(packet["stage"], packet["reader"], packet_sha256(packet),
                            {i["item"] for i in packet["items"]}, doc)


def _read_answers(path: Path):
    try:
        return strict_loads(read_regular(path))
    except EvaluationError:
        raise LockError("the answer file is unreadable") from None


def _lock_doc(packet: dict, answers_path: Path) -> dict:
    return {"version": 1, "stage": packet["stage"], "reader": packet["reader"],
            "packet_sha256": packet_sha256(packet), "answers_sha256": sha256_hex(read_regular(answers_path))}


def lock(packet: dict, answers_path: Path, lock_path: Path) -> None:
    """Lock complete answers to this packet in a new file; an existing lock is never replaced."""
    problems = _packet_problems(packet, _read_answers(answers_path))
    if problems:
        raise LockError(f"{packet['stage']}: {problems[0]}")
    write_new_file(lock_path, canonical_dumps(_lock_doc(packet, answers_path)))


def verify_lock(packet: dict, answers_path: Path, lock_path: Path) -> None:
    """The lock names this packet and reader, and the answers are complete and unchanged."""
    stage = packet["stage"]
    try:
        held = strict_loads(read_regular(lock_path))
    except EvaluationError:
        raise LockError(f"{stage}: no readable lock") from None
    problems = _packet_problems(packet, _read_answers(answers_path))
    if problems:
        raise LockError(f"{stage}: {problems[0]}")
    if held != _lock_doc(packet, answers_path):
        raise LockError(f"{stage}: the lock does not match this packet, reader and these answers")


# --- Scores -----------------------------------------------------------------------

def _check_scored(key: dict, doc) -> dict:
    problems = _answer_problems(key["stage"], key["reader"], key["packet_sha256"], set(key["items"]), doc)
    if problems:
        raise ScoringError(problems[0])
    return doc["answers"]


def _normalized(question: str, value):
    if question == "qualifying":
        return sorted(value)
    if question == "sources":
        return {f: sorted(ids) for f, ids in value.items()}
    return value


def score_comprehension(key: dict, doc) -> dict:
    """Correct answers per arm and question, out of the items in that arm."""
    answers = _check_scored(key, doc)
    result = {arm: {"items": 0, **{q: 0 for q in QUESTIONS}} for arm in ARMS}
    fallback = {"items": 0, **{q: 0 for q in QUESTIONS}}
    for item, entry in key["items"].items():
        arm = result[entry["arm"]]
        arm["items"] += 1
        for q in QUESTIONS:
            right = _normalized(q, answers[item][q]) == _normalized(q, entry["expected"][q])
            if entry["fallback"]:
                fallback[q] += right   # the reader read the template here
            else:
                arm[q] += right
        fallback["items"] += entry["fallback"]
    return {"by_arm": result, "model_fallback_items": fallback}


def score_preference(key: dict, doc, *, threshold: int, readers: int) -> dict:
    """Model preferred, template preferred, ties and fallbacks, out of every alert.

    Ties and fallbacks count against the model: it must be preferred outright.
    """
    answers = _check_scored(key, doc)
    picked = {"model": [], "template": [], "tie": []}
    for item, entry in key["items"].items():
        choice = answers[item]["choice"]
        if choice == "tie":
            arm = "tie"
        else:
            arm = entry["left"] if choice == "left" else ("model" if entry["left"] == "template" else "template")
        picked[arm].append(answers[item]["reason"])
    denominator = len(key["items"]) + len(key["fallback_alerts"])
    return {
        "model_preferred": {"n": len(picked["model"]), "of": denominator},
        "template_preferred": {"n": len(picked["template"]), "of": denominator},
        "ties": len(picked["tie"]), "model_fallbacks": len(key["fallback_alerts"]),
        "threshold": threshold, "meets_threshold": len(picked["model"]) >= threshold,
        "reasons": picked,
        "label": "pilot judgment of one reviewer" if readers == 1 else f"judgments of {readers} reviewers",
    }
