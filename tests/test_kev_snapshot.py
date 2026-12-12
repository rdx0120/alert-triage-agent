"""The KEV snapshot's pinned, verified source (T18). Offline: nothing here downloads."""

from __future__ import annotations

import copy
import hashlib
import importlib.util
import json

import pytest

from triage.config import REPO_ROOT

SNAPSHOT = REPO_ROOT / "data" / "kev_epss_snapshot.json"
COMMIT = "0123456789abcdef0123456789abcdef01234567"


def _builder():
    spec = importlib.util.spec_from_file_location("build_kev_epss", REPO_ROOT / "scripts" / "build_kev_epss.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


b = _builder()


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    """Any download in these tests is a bug: the tests must run offline."""
    def refuse(url):
        raise AssertionError(f"download attempted: {url}")
    monkeypatch.setattr(b, "fetch_bytes", refuse)
    monkeypatch.setattr(b, "fetch_json", refuse)


def source(vulns=None, *, version="2099.01.01", count=None) -> bytes:
    """A synthetic KEV catalog in the upstream shape, as bytes."""
    vulns = vulns if vulns is not None else [
        {"cveID": "CVE-2099-0001", "dateAdded": "2099-01-01", "vendorProject": "Example", "product": "Widget",
         "vulnerabilityName": "Example Widget flaw", "knownRansomwareCampaignUse": "Known"},
        {"cveID": "CVE-2099-0002", "dateAdded": "2099-01-01", "vendorProject": "Example", "product": "Gadget",
         "vulnerabilityName": "Example Gadget flaw", "knownRansomwareCampaignUse": "Unknown"}]
    blob = {"catalogVersion": version, "count": len(vulns) if count is None else count, "vulnerabilities": vulns}
    return json.dumps(blob).encode()


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# --- The committed snapshot ------------------------------------------------------------------------

def test_the_committed_snapshot_names_a_pinned_source():
    """The snapshot does not say which upstream commit and bytes it was built from."""
    snapshot = json.loads(SNAPSHOT.read_text(encoding="utf-8"))
    meta = snapshot["meta"]
    src = meta["kev_source"]
    assert set(src) == {"repository", "commit", "path", "sha256"}
    assert (src["repository"], src["path"]) == ("cisagov/kev-data", "known_exploited_vulnerabilities.json")
    assert b.COMMIT.fullmatch(src["commit"]) and b.SHA256.fullmatch(src["sha256"])
    assert meta["kev_count"] == sum(1 for rec in snapshot["cves"].values() if rec["in_kev"])


def test_the_provenance_entry_names_the_same_source():
    snapshot = json.loads(SNAPSHOT.read_text(encoding="utf-8"))
    src = snapshot["meta"]["kev_source"]
    entries = json.loads((REPO_ROOT / "provenance.json").read_text(encoding="utf-8"))["files"]
    (entry,) = [e for e in entries if e["path"] == "data/kev_epss_snapshot.json"]
    assert src["commit"] in entry["source"] and src["sha256"] in entry["source"]
    assert snapshot["meta"]["kev_catalog_version"] in entry["source"]


# --- The source is pinned and verified ---------------------------------------------------------------

@pytest.mark.parametrize("ref", ["develop", "main", "7606917", COMMIT.upper(), COMMIT + "0", ""])
def test_a_branch_or_partial_commit_is_refused(ref):
    """The builder reads a moving branch, or a ref that could name more than one commit."""
    with pytest.raises(b.SourceError):
        b.kev_url(ref)


def test_the_url_names_the_commit():
    assert b.kev_url(COMMIT) == (f"https://raw.githubusercontent.com/cisagov/kev-data/{COMMIT}/"
                                 "known_exploited_vulnerabilities.json")


@pytest.mark.parametrize("change", ["other_bytes", "bad_expected", "no_version", "count_mismatch"])
def test_an_unverified_source_is_refused(change):
    data = source()
    expected = sha(data)
    if change == "other_bytes":
        data = data + b" "
    elif change == "bad_expected":
        expected = expected.upper()
    elif change == "no_version":
        data = json.dumps({"count": 0, "vulnerabilities": []}).encode()
        expected = sha(data)
    else:
        data = source(count=3)
        expected = sha(data)
    with pytest.raises(b.SourceError):
        b.verify_kev_source(data, expected)


def test_a_build_records_its_source_and_takes_kev_only_from_it():
    data = source()
    snapshot = b.build(data, COMMIT, sha(data), epss=False)
    assert snapshot["meta"]["kev_source"] == {"repository": "cisagov/kev-data", "commit": COMMIT,
                                               "path": "known_exploited_vulnerabilities.json", "sha256": sha(data)}
    assert snapshot["meta"]["kev_catalog_version"] == "2099.01.01" and snapshot["meta"]["kev_count"] == 2
    assert snapshot["cves"]["CVE-2099-0001"]["kev_known_ransomware"] is True
    assert {c for c, rec in snapshot["cves"].items() if rec["in_kev"]} == {"CVE-2099-0001", "CVE-2099-0002"}
    assert b.check_snapshot(snapshot, data) == []


def test_a_build_with_the_wrong_hash_writes_nothing(tmp_path, capsys):
    data = source()
    kev_file = tmp_path / "kev.json"
    kev_file.write_bytes(data)
    out = tmp_path / "snapshot.json"
    code = b.main([str(out), "--kev-commit", COMMIT, "--kev-sha256", "0" * 64, "--kev-file", str(kev_file),
                   "--no-epss"])
    assert code == 1 and not out.exists()
    assert "refused" in capsys.readouterr().out


def test_a_build_without_a_pin_is_refused(tmp_path):
    with pytest.raises(SystemExit) as raised:
        b.main([str(tmp_path / "snapshot.json"), "--no-epss"])
    assert raised.value.code == 2 and not (tmp_path / "snapshot.json").exists()


def test_a_fetch_reads_only_the_pinned_commit(tmp_path, monkeypatch):
    data = source()
    seen = []
    monkeypatch.setattr(b, "fetch_bytes", lambda url: seen.append(url) or data)
    out = tmp_path / "snapshot.json"
    assert b.main([str(out), "--kev-commit", COMMIT, "--kev-sha256", sha(data), "--no-epss"]) == 0
    assert seen == [b.kev_url(COMMIT)]
    assert json.loads(out.read_text())["meta"]["kev_source"]["commit"] == COMMIT


# --- Checking a snapshot against its source ------------------------------------------------------------

def _built():
    data = source()
    return b.build(data, COMMIT, sha(data), epss=False), data


def _edit(snapshot, change):
    s = copy.deepcopy(snapshot)
    if change == "field":
        s["cves"]["CVE-2099-0001"]["kev_vendor"] = "Other"
    elif change == "dropped":
        del s["cves"]["CVE-2099-0002"]
    elif change == "added":
        s["cves"]["CVE-2099-0003"] = {"in_kev": True}
    elif change == "membership":
        s["cves"]["CVE-2099-0002"]["in_kev"] = False
    elif change == "version":
        s["meta"]["kev_catalog_version"] = "2099.01.02"
    elif change == "count":
        s["meta"]["kev_count"] = 3
    elif change == "no_source":
        del s["meta"]["kev_source"]
    elif change == "other_repository":
        s["meta"]["kev_source"]["repository"] = "example/kev-data"
    elif change == "branch":
        s["meta"]["kev_source"]["commit"] = "develop"
    return s


@pytest.mark.parametrize("change", ["field", "dropped", "added", "membership", "version", "count", "no_source",
                                    "other_repository", "branch"])
def test_a_snapshot_that_differs_from_its_source_is_reported(change):
    snapshot, data = _built()
    assert b.check_snapshot(_edit(snapshot, change), data) != []


def test_a_source_file_other_than_the_named_one_is_reported():
    snapshot, data = _built()
    assert b.check_snapshot(snapshot, source(version="2099.01.02")) != []


def test_the_check_command_exits_nonzero_on_a_mismatch(tmp_path, capsys):
    snapshot, data = _built()
    snap_file, kev_file = tmp_path / "snapshot.json", tmp_path / "kev.json"
    snap_file.write_text(json.dumps(_edit(snapshot, "field")))
    kev_file.write_bytes(data)
    assert b.main(["--check", str(snap_file), "--kev-file", str(kev_file)]) == 1
    assert "mismatch" in capsys.readouterr().out
    snap_file.write_text(json.dumps(snapshot))
    assert b.main(["--check", str(snap_file), "--kev-file", str(kev_file)]) == 0
