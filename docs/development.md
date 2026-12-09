# Development

Procedures for maintaining the repository: the pinned evaluation
environment, the dependency locks, the secret scan and data files, and the
threat-intelligence snapshots. Installing, running and testing the project
are in the [README](../README.md).

## Evaluation host

The evaluation runs in an environment pinned file by file, for CPython 3.12 on
Linux x86_64 only (DD-032). Three hash-pinned locks hold exactly the versions
that passed the real-model tests, and each is installed from one index. In a
fresh virtual environment, from the repository root:

```bash
python -m pip install --isolated --require-hashes --no-deps --index-url https://pypi.org/simple -r requirements/eval-pip.lock
python -m pip install --isolated --require-hashes --no-deps --index-url https://download.pytorch.org/whl/cpu -r requirements/eval-torch.lock
python -m pip install --isolated --require-hashes --no-deps --index-url https://pypi.org/simple -r requirements/eval.lock
python -m pip install --isolated --no-deps --no-build-isolation -e .
python -m pip check
```

`--isolated` ignores pip's configuration files and `PIP_*` variables, so no
other index can take part. The evaluation clone has no git remote, so
`pip freeze` lists the project as `-e <clone>` instead of naming a commit;
the commit evaluated is recorded with each pass (DD-034). On other
platforms, use the README's [installation instructions](../README.md#installation);
they are not pinned. To change a version, edit `requirements/eval.in`,
regenerate `requirements/eval.lock` with the command in its header, take a
changed torch or pip hash from its index's published SHA-256, and rerun
`python -m pytest -m slow` on the evaluation host.

## Dependency locks

CI installs only the hash-pinned `requirements/ci.lock`. After changing
dependencies in `pyproject.toml`, regenerate the lock with
[uv](https://docs.astral.sh/uv/), a tool used only for this step, not a
project dependency:

```bash
uv pip compile pyproject.toml requirements/build.in --extra dev --generate-hashes --universal --python-version 3.11 -o requirements/ci.lock
```

## Secret scan and data files

A second CI job, `secrets`, scans every reachable commit for secrets with
gitleaks v8.30.1, a release binary verified by SHA-256 and used only in CI
(DD-028). `scripts/secret_scan.py` first runs synthetic controls on
throwaway repositories, then the full scan, and fails if the scanner's
commit count differs from one computed independently with git. The offline
suite checks the scan script with a fake scanner, and checks that every file
in the git index follows the synthetic-data rules of its path and that every
data-bearing file has an exact entry in `provenance.json`. After editing a
data file, update its `sha256` there; after regenerating the Sigma samples,
`scripts/build_sample_alerts.py` does that for them.

## Threat-intelligence snapshots

Refresh the threat-intelligence snapshots:

```bash
python scripts/build_kev_epss.py data/kev_epss_snapshot.json
python scripts/build_attack_subset.py <enterprise-attack.json> data/attack_techniques.json --release v20.0
```
