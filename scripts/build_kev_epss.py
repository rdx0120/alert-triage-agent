"""Build a local KEV + EPSS snapshot so lookups are offline and reproducible.

Usage:
    python scripts/build_kev_epss.py data/kev_epss_snapshot.json --kev-commit <sha> --kev-sha256 <hex>
    python scripts/build_kev_epss.py data/kev_epss_snapshot.json --kev-commit <sha> --kev-sha256 <hex> \\
        --kev-file known_exploited_vulnerabilities.json --no-epss
    python scripts/build_kev_epss.py --check data/kev_epss_snapshot.json --kev-file known_exploited_vulnerabilities.json

The KEV catalog is read from one commit of github.com/cisagov/kev-data, never
from a branch, and its bytes must have the SHA-256 given on the command line,
taken from that commit by the person running the build (T18). The snapshot
records the repository, commit, path and SHA-256 it was built from. --check
verifies an existing snapshot against a downloaded copy of the source it
names: the hash, the catalog version and count, and every KEV entry. The
severity policy reads KEV membership (DD-039), so these entries matter.

EPSS comes from the FIRST API, which publishes no hash to verify; EPSS
values are shown to the model but no guardrail or severity rule uses them.
EPSS is fetched for every KEV CVE plus any CVE listed in
data/cves_of_interest.txt. A CVE outside that set gets epss = null, which the
lookup reports as unknown rather than as "low risk".

KEV parsing and the EPSS batching mirror kev-epss-prioritizer's enrich/
modules (same feeds, same "knownRansomwareCampaignUse == Known" rule, same
100-CVE EPSS batches). Standard library only.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

KEV_REPOSITORY = "cisagov/kev-data"
KEV_PATH = "known_exploited_vulnerabilities.json"
EPSS_API = "https://api.first.org/data/v1/epss"
BATCH_SIZE = 100
EXTRA_CVES = Path(__file__).resolve().parent.parent / "data" / "cves_of_interest.txt"
COMMIT = re.compile(r"^[0-9a-f]{40}$")
SHA256 = re.compile(r"^[0-9a-f]{64}$")
KEV_FIELDS = ("in_kev", "kev_date_added", "kev_vendor", "kev_product", "kev_name", "kev_known_ransomware")


class SourceError(Exception):
    """The KEV source is not the pinned one, or does not hold a consistent catalog."""


def kev_url(commit: str) -> str:
    """The raw file at one commit: a branch name is refused, so the source cannot move."""
    if not COMMIT.fullmatch(commit):
        raise SourceError("the KEV commit must be a full 40-character lowercase commit SHA")
    return f"https://raw.githubusercontent.com/{KEV_REPOSITORY}/{commit}/{KEV_PATH}"


def fetch_bytes(url: str) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "alert-triage-agent"})
    with urllib.request.urlopen(req, timeout=60) as resp:
        return resp.read()


def fetch_json(url: str) -> dict:
    return json.loads(fetch_bytes(url))


def verify_kev_source(data: bytes, expected_sha256: str) -> dict:
    """The parsed catalog, only if its bytes have the expected hash and its counts agree."""
    if not SHA256.fullmatch(expected_sha256):
        raise SourceError("the expected KEV SHA-256 must be 64 lowercase hex characters")
    actual = hashlib.sha256(data).hexdigest()
    if actual != expected_sha256:
        raise SourceError(f"KEV source SHA-256 is {actual}, expected {expected_sha256}")
    blob = json.loads(data)
    vulnerabilities = blob.get("vulnerabilities")
    if not isinstance(blob.get("catalogVersion"), str) or not isinstance(vulnerabilities, list):
        raise SourceError("KEV source has no catalog version or vulnerability list")
    if blob.get("count") != len(vulnerabilities):
        raise SourceError("KEV source count differs from its vulnerability list")
    return blob


def parse_kev(blob: dict) -> dict[str, dict]:
    out = {}
    for v in blob.get("vulnerabilities", []):
        cve = (v.get("cveID") or "").upper()
        if cve:
            out[cve] = {
                "in_kev": True,
                "kev_date_added": v.get("dateAdded"),
                "kev_vendor": v.get("vendorProject"),
                "kev_product": v.get("product"),
                "kev_name": v.get("vulnerabilityName"),
                "kev_known_ransomware": str(v.get("knownRansomwareCampaignUse", "")).strip().lower() == "known",
            }
    if not out:
        raise SystemExit("KEV feed parsed to zero entries; refusing to write an empty snapshot")
    return out


def kev_source(commit: str, sha256: str) -> dict:
    return {"repository": KEV_REPOSITORY, "commit": commit, "path": KEV_PATH, "sha256": sha256}


def check_snapshot(snapshot: dict, kev_data: bytes) -> list[str]:
    """Every way the snapshot differs from the pinned source it names; empty if it matches."""
    meta = snapshot.get("meta", {})
    source = meta.get("kev_source")
    if not isinstance(source, dict) or set(source) != {"repository", "commit", "path", "sha256"}:
        return ["the snapshot names no KEV source"]
    pinned = (source["repository"], source["path"]) == (KEV_REPOSITORY, KEV_PATH)
    if not pinned or not COMMIT.fullmatch(str(source["commit"])):
        return ["the snapshot's KEV source is not a commit of the pinned repository and path"]
    try:
        blob = verify_kev_source(kev_data, str(source["sha256"]))
    except SourceError as error:
        return [str(error)]
    problems = []
    if meta.get("kev_catalog_version") != blob["catalogVersion"]:
        problems.append("catalog version differs from the source")
    if meta.get("kev_count") != blob["count"]:
        problems.append("catalog count differs from the source")
    kev = parse_kev(blob)
    cves = snapshot.get("cves", {})
    listed = {c for c, rec in cves.items() if rec.get("in_kev")}
    if listed != set(kev):
        problems.append(f"{len(listed ^ set(kev))} CVEs differ in KEV membership")
    for cve in sorted(set(kev) & listed):
        if {k: cves[cve].get(k) for k in KEV_FIELDS} != kev[cve]:
            problems.append(f"{cve}: KEV fields differ from the source")
    return problems


def fetch_epss(cves: list[str]) -> tuple[dict[str, dict], str | None]:
    scores, score_date = {}, None
    for i in range(0, len(cves), BATCH_SIZE):
        batch = ",".join(cves[i:i + BATCH_SIZE])
        for row in fetch_json(f"{EPSS_API}?cve={batch}").get("data", []):
            scores[row["cve"].upper()] = {"epss": float(row["epss"]), "epss_percentile": float(row["percentile"])}
            score_date = row.get("date", score_date)
    return scores, score_date


def build(kev_data: bytes, commit: str, expected_sha256: str, *, epss: bool = True) -> dict:
    kev_url(commit)   # validates the commit before anything is used
    kev_blob = verify_kev_source(kev_data, expected_sha256)
    cves = parse_kev(kev_blob)

    extra = []
    if EXTRA_CVES.exists():
        extra = [l.strip().upper() for l in EXTRA_CVES.read_text().splitlines() if l.strip() and not l.startswith("#")]
    for cve in extra:
        cves.setdefault(cve, {"in_kev": False})

    epss_date = None
    if epss:
        scores, epss_date = fetch_epss(sorted(cves))
        for cve, s in scores.items():
            cves.setdefault(cve, {"in_kev": False}).update(s)
    for rec in cves.values():
        rec.setdefault("epss", None)
        rec.setdefault("epss_percentile", None)

    return {
        "meta": {
            "kev_catalog_version": kev_blob.get("catalogVersion"),
            "kev_count": kev_blob.get("count"),
            "kev_source": kev_source(commit, expected_sha256),
            "epss_date": epss_date,  # null means EPSS was not fetched
            "built_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        },
        "cves": dict(sorted(cves.items())),
    }


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("out", type=Path, nargs="?", help="snapshot to write")
    ap.add_argument("--check", type=Path, metavar="SNAPSHOT", help="verify SNAPSHOT against --kev-file instead")
    ap.add_argument("--kev-commit", help="the cisagov/kev-data commit to build from (40 hex characters)")
    ap.add_argument("--kev-sha256", help="the SHA-256 of known_exploited_vulnerabilities.json at that commit")
    ap.add_argument("--kev-file", type=Path, help="a downloaded copy of the source instead of fetching it")
    ap.add_argument("--no-epss", action="store_true", help="skip EPSS (scores recorded as null)")
    args = ap.parse_args(argv)

    if args.check is not None:
        if args.out is not None or args.kev_file is None or args.kev_commit or args.kev_sha256:
            ap.error("--check takes a snapshot and --kev-file only; the snapshot names its own source")
        snapshot = json.loads(args.check.read_text(encoding="utf-8"))
        problems = check_snapshot(snapshot, args.kev_file.read_bytes())
        for problem in problems[:20]:
            print(f"mismatch: {problem}")
        if problems:
            return 1
        source = snapshot["meta"]["kev_source"]
        print(f"{args.check} matches {source['repository']}@{source['commit']} ({source['sha256']})")
        return 0

    if args.out is None or not args.kev_commit or not args.kev_sha256:
        ap.error("building needs an output path, --kev-commit and --kev-sha256")
    try:
        data = args.kev_file.read_bytes() if args.kev_file else fetch_bytes(kev_url(args.kev_commit))
        snapshot = build(data, args.kev_commit, args.kev_sha256, epss=not args.no_epss)
    except SourceError as error:
        print(f"refused: {error}")
        return 1
    args.out.write_text(json.dumps(snapshot, indent=1) + "\n", encoding="utf-8")
    meta = snapshot["meta"]
    print(f"KEV {meta['kev_catalog_version']} from {KEV_REPOSITORY}@{args.kev_commit}: "
          f"{len(snapshot['cves'])} CVEs, EPSS date {meta['epss_date']} -> {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
