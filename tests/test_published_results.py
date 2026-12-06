"""The published evaluation results (DD-036): exactly the expected files, recomputed byte for byte.

These tests read only the committed repository. They never contact a model
server or the network: the recomputation runs the frozen scorer on the
committed public copies, and the preregistration test reads the evaluated
commit from this clone's own history.
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
from datetime import datetime

import pytest
import yaml

from evaluation import common, report
from triage.config import REPO_ROOT

RESULTS = REPO_ROOT / "eval" / "results"
PASSES = {"baseline-001": "baseline", "model-001": "model"}
PASS_FILES = ("environment.json", "files.sha256", "ledger.jsonl", "redactions.json")
RUN_FILES = ("audit.jsonl", "harness.json", "summary.json")
TOP_FILES = ("index.json", "results.json", "setup.json")
# The value every pass checked before it started, recorded independently of
# this repository; the manifest at HEAD and at the evaluated commit must both
# still hash to it.
MANIFEST_SHA256 = "444d0dc9f28f0a8b56693f5daa1c8b603ae06d8034f2c5bdba0013c20dc18af8"
SCORER_SOURCES = ("evaluation/common.py", "evaluation/records.py", "evaluation/scorer.py")


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _json(path):
    return json.loads(path.read_bytes())


def _expected_paths() -> set[str]:
    """Every published path, from the frozen run order alone: no listing of the directory is trusted."""
    order = _json(REPO_ROOT / "eval" / "order.json")
    paths = set(TOP_FILES)
    for pass_id, sequence in PASSES.items():
        paths |= {f"{pass_id}/{name}" for name in PASS_FILES}
        for entry in order[sequence]:
            paths |= {f"{pass_id}/run-{entry['position']:04d}.{kind}" for kind in RUN_FILES}
    return paths


def _published_paths() -> set[str]:
    found = set()
    for root, dirs, files in os.walk(RESULTS, followlinks=False):
        for name in dirs + files:
            path = os.path.join(root, name)
            rel = os.path.relpath(path, RESULTS).replace(os.sep, "/")
            assert not os.path.islink(path), rel
            if name in files:
                assert os.path.isfile(path), rel
                found.add(rel)
    return found


# --- The published files ---------------------------------------------------------------------

def test_exactly_the_expected_467_paths_are_published():
    expected = _expected_paths()
    assert len(expected) == 467
    assert _published_paths() == expected


def test_each_pass_directory_is_exactly_its_hash_list():
    for pass_id in PASSES:
        directory = RESULTS / pass_id
        listed = {}
        for line in (directory / "files.sha256").read_text(encoding="ascii").splitlines():
            digest, name = line.split("  ")
            listed[name] = digest
        present = {p.name for p in directory.iterdir()} - {"files.sha256"}
        assert set(listed) == present, pass_id
        for name, digest in listed.items():
            assert _sha256((directory / name).read_bytes()) == digest, f"{pass_id}/{name}"


def test_the_index_binds_both_hash_lists():
    index = (RESULTS / "index.json").read_bytes()
    assert common.canonical_dumps(json.loads(index)) == index
    assert json.loads(index) == {"version": 1, "passes": [
        {"pass_id": pass_id, "class": "complete", "files_sha256": _sha256((RESULTS / pass_id / "files.sha256").read_bytes())}
        for pass_id in PASSES]}
    assert _json(RESULTS / "results.json")["index_sha256"] == _sha256(index)


def test_setup_is_derived_from_the_manifest():
    execution = _json(REPO_ROOT / "eval" / "manifest.json")["execution"]
    assert execution["think"] is False
    derived = {"model": execution["ollama"]["model"], "digest": execution["ollama"]["digest"], "think": execution["think"]}
    assert (RESULTS / "setup.json").read_bytes() == common.canonical_dumps(derived)


def test_results_are_recomputed_byte_for_byte(tmp_path):
    out = tmp_path / "results.json"
    args = [sys.executable, "-s", "-B", "-P", str(REPO_ROOT / "evaluation" / "scorer.py"), "results",
            "--registry", "eval/cases.json", "--labels", "eval/labels.json", "--order", "eval/order.json",
            "--setup", "eval/results/setup.json", "--index", "eval/results/index.json", "--out", str(out)]
    for pass_id in PASSES:
        args += ["--pass", f"{pass_id}=eval/results/{pass_id}",
                 "--redactions", f"{pass_id}=eval/results/{pass_id}/redactions.json"]
    proc = subprocess.run(args, cwd=REPO_ROOT, capture_output=True, text=True, timeout=600)
    assert (proc.returncode, proc.stdout, proc.stderr) == (0, "", "")
    assert out.read_bytes() == (RESULTS / "results.json").read_bytes()


def test_the_readme_block_is_the_rendering_of_the_results():
    readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    assert readme.count(report.BEGIN) == 1 and readme.count(report.END) == 1
    start = readme.index(report.BEGIN)
    end = readme.index(report.END) + len(report.END) + 1
    assert readme[start:end] == report.render(_json(RESULTS / "results.json"))


# --- The frozen inputs -----------------------------------------------------------------------

def test_the_scorer_and_every_evaluation_input_equal_the_manifest():
    manifest = (REPO_ROOT / "eval" / "manifest.json").read_bytes()
    assert _sha256(manifest) == MANIFEST_SHA256
    entries = {e["path"]: e["sha256"] for e in json.loads(manifest)["files"]}
    frozen = [p for p in entries if p.startswith("eval/")] + list(SCORER_SOURCES)
    assert len(frozen) > len(SCORER_SOURCES)
    for path in frozen:
        assert _sha256((REPO_ROOT / path).read_bytes()) == entries[path], path
    assert _json(RESULTS / "results.json")["scorer"] == [{"path": p, "sha256": entries[p]} for p in SCORER_SOURCES]


# --- The preregistration record --------------------------------------------------------------

def _prereg() -> dict:
    data = (REPO_ROOT / "eval" / "preregistration.json").read_bytes()
    assert common.canonical_dumps(json.loads(data)) == data
    return json.loads(data)


def _git(*args) -> str:
    proc = subprocess.run(["git", "-C", str(REPO_ROOT), *args], capture_output=True, timeout=60)
    return proc.stdout.decode("ascii").strip() if proc.returncode == 0 else ""


def test_the_evaluated_commit_holds_the_recorded_manifest():
    # Never skipped: a clone without the evaluated commit fails here, so CI
    # checks out the full history.
    pre = _prereg()
    sha = pre["merge_sha"]
    if _git("rev-parse", "--verify", "--quiet", f"{sha}^{{commit}}") != sha:
        pytest.fail("the evaluated commit is not in this clone: fetch the full history")
    assert _git("rev-parse", f"{sha}^{{tree}}") == pre["merge_tree"]
    assert _git("rev-parse", f"{sha}^1") == pre["merge_parent"]
    shown = subprocess.run(["git", "-C", str(REPO_ROOT), "show", f"{sha}:eval/manifest.json"],
                           capture_output=True, timeout=60, check=True).stdout
    assert _sha256(shown) == pre["manifest_sha256"] == MANIFEST_SHA256


def test_every_pass_names_the_preregistered_commit():
    pre = _prereg()
    for pass_id in PASSES:
        env = _json(RESULTS / pass_id / "environment.json")
        assert (env["merge_sha"], env["merge_tree"], env["head_tree"], env["manifest_sha256"]) == \
            (pre["merge_sha"], pre["merge_tree"], pre["merge_tree"], pre["manifest_sha256"]), pass_id
        assert pre["pass_starts"][pass_id] == env["started_at"], pass_id
    assert set(pre["pass_starts"]) == set(PASSES)


def _time(text: str) -> datetime:
    assert text.endswith("Z")
    return datetime.fromisoformat(text[:-1] + "+00:00")


def test_every_recorded_time_precedes_every_pass_start():
    pre = _prereg()
    before = pre["recorded_before_passes"]
    assert before["ci_run"]["head_sha"] == pre["merge_sha"] and before["ci_run"]["conclusion"] == "success"
    recorded = [before["pull_request"]["merged_at"], before["merge_commit"]["committed_at"],
                before["ci_run"]["created_at"], before["record_comment"]["created_at"],
                before["record_comment"]["updated_at"]]
    first_start = min(_time(t) for t in pre["pass_starts"].values())
    assert all(_time(t) < first_start for t in recorded)
    assert "not itself prospective" in pre["written"]


def test_ci_checks_out_the_history_the_preregistration_test_needs():
    workflow = yaml.safe_load((REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
    checkout = workflow["jobs"]["test"]["steps"][0]
    assert checkout["with"] == {"fetch-depth": 0, "persist-credentials": False}
