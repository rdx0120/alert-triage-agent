# alert-triage-agent

[![ci](https://github.com/rdx0120/alert-triage-agent/actions/workflows/ci.yml/badge.svg)](https://github.com/rdx0120/alert-triage-agent/actions/workflows/ci.yml)

A read-only LLM agent that turns a security alert into a structured
investigation summary: likely MITRE ATT&CK technique, severity, the evidence
behind each finding, next investigative steps, and an explicit list of what
could not be determined.

The design assumes the model can be misled. Alert fields are attacker-
influenced text, so the security controls live in code around the model rather
than in the prompt: the agent has no tools that can change anything, every tool
call passes through a validating gateway, and empty or failed lookups are
reported as missing data instead of being filled in.

> **Status:** early development. The data layer, the tool gateway, the five
> read-only tools (four offered to the model), alert ingestion, deterministic enrichment, the agent loop,
> the rule-based baseline backend, the output guardrails (including the
> injection tripwire and spotlighting), the Markdown summary renderer, the
> metadata-only audit writer and the command-line runner are implemented and
> tested. An Ollama backend for local models is implemented and tested
> against a simulated server. The service is planned; see
> [Roadmap](#roadmap). The measured results of a 30-case synthetic evaluation
> pilot are published under [Evaluation](#evaluation).

**Scope.** Lab project. All alerts, hosts and inventory data are synthetic;
threat-intelligence data comes from public sources. It is not a production
service.

## Architecture

```
 alert JSON (untrusted)
        │
        ▼
 ┌─────────────────────────────┐
 │ normalize + validate        │  Wazuh 4.x and Sigma inputs, size caps     [implemented]
 └─────────────┬───────────────┘
               ▼
 ┌─────────────────────────────┐
 │ deterministic enrichment    │  rule tags → ATT&CK, host → asset,         [implemented]
 │ (code, before any model)    │  CVEs → KEV/EPSS, techniques → runbooks,
 │                             │  top runbook → its triage steps
 └─────────────┬───────────────┘
               ▼
 ┌─────────────────────────────┐      ┌──────────────────────────────────┐
 │ LLM agent loop              │─────▶│ run_tool() gateway               │ [implemented]
 │ step and tool-call caps     │      │ allow-list · argument schemas ·  │
 └─────────────┬───────────────┘      │ fail-closed · evidence IDs       │
               │                      └───────────────┬──────────────────┘
               │                                      ▼
               │                      attack_lookup · kev_epss_lookup ·   [implemented]
               │                      asset_context · runbook_search
               ▼                      (local, read-only snapshots)
 ┌─────────────────────────────┐
 │ output guardrails (code)    │  citation re-check · ATT&CK allow-list ·   [implemented]
 │                             │  severity floor · injection tripwire ·
 │                             │  fail-closed statuses · human approval
 └─────────────┬───────────────┘
               ▼
 TriageSummary (JSON + Markdown)  ·  JSONL audit log
```

### Trust boundaries

| Input | Trust | Handling |
|---|---|---|
| Alert fields (command lines, usernames, paths) | Untrusted | Validated and size-capped; strict patterns before reaching any lookup; sent in a separate prompt section that the instructions describe as data; in that section every whitespace character is datamarked as `ˆ` (spotlighting). The model may still be influenced by this text, so the output is not trusted either |
| Local snapshots (ATT&CK, KEV/EPSS, assets, runbooks) | Trusted, versioned | Built offline by `scripts/`, with source version and hash recorded |
| Model output | Untrusted | Schema-validated draft (`ModelDraft`); every finding lists sources, and a draft is accepted only if each cited evidence ID was shown to the model in this run and each cited alert field is present (missing-data findings may cite absence). The output guardrails then re-check every citation, bind a technique to its own lookup, keep severity at or above the rule's level and take asset facts and gaps from code; whether free text follows from its sources is not checked |

## Security controls

| Control | Threat addressed | Status |
|---|---|---|
| No state-changing tools: tools cannot write, delete, execute or make network calls | Prompt injection turning into actions | Implemented |
| Tool allow-list and Pydantic argument validation in a single gateway | Tool misuse; injected text reaching lookups | Implemented |
| `requires_human_approval` fixed to `true` by the schema | Autonomous containment | Implemented |
| Fail closed: an `ok` result must carry data; errors, empty and unknown results are distinct statuses | Silent failures read as "nothing found" | Implemented |
| Untrusted input not echoed in validation errors | Re-injection through error messages | Implemented |
| Raw alert caps: 256 KiB per alert (checked before parsing), nesting depth 5, 50 event fields, 4,096 characters per field | Oversized or deeply nested input | Implemented |
| Invalid UTF-8 and unpaired surrogates replaced with U+FFFD; repeated JSON keys keep the first value; both counted in `ingest_warnings` | Alerts kept from triage by malformed text; values overwritten through repeated keys | Implemented |
| Techniques and CVEs read only from rule metadata and scanner fields, never from event text | Attacker text steering severity or lookups | Implemented |
| Hostname and alert-ID allow-list patterns; ingestion problems reported as `ingest_warnings` | Injected identifiers; silently dropped fields | Implemented |
| Revoked ATT&CK IDs resolved to their replacement | Stale technique mappings | Implemented |
| Enrichment lookups take arguments only from rule metadata and allow-listed identifiers; the runbook query is built from ATT&CK data, and the runbook detail's file name from that search's result, never alert text | Attacker text choosing lookups or retrieved guidance | Implemented |
| The enrichment-only runbook detail is not offered to the model, and a model call that names it is refused before the evidence log | The model reaching a tool it was not given | Implemented |
| "Not found" recorded as a gap; a failed lookup marks the enrichment degraded | Broken lookups read as "nothing found" | Implemented |
| Runbook retrieval with a minimum similarity score | Irrelevant context presented as guidance | Implemented |
| Spotlighting (datamarking): in the model's view of untrusted alert text every whitespace character is shown as `ˆ`, and the system prompt says marked text is data; caret obfuscation and invisible characters are preserved | Indirect prompt injection | Implemented |
| Injection tripwire: alert text addressed to an AI system (instruction overrides, chat markup, verdict steering and similar, matched after Unicode normalization) sets `injection_suspected`, lists the signals and raises severity to at least high | Alerts that address the model | Implemented |
| Severity floor: final severity never below the detection rule's level; a draft below it is raised and flagged | Injection downgrading an alert | Implemented |
| Draft citations restricted to evidence shown in this run and checked before a draft is accepted; unknown-tool errors and evidence left out of the prompt are not citable | Fabricated provenance | Implemented |
| ATT&CK allow-list on output: a technique must be current in the local snapshot, looked up and shown in this run, and cited by its lookup or the rule's tags; otherwise the rule's technique is used and the rejection flagged | Hallucinated findings | Implemented |
| Citation relevance: technique claims are bound to their evidence and asset facts and enrichment gaps come from code; whether free text follows from its sources is measured in evaluation | Unsupported claims | Partial |
| Model-call, tool-call and time limits; prompts bounded in bytes so they fit the context window, with output space reserved; investigation turns limited to 384 output tokens | Unbounded consumption; silent context truncation | Implemented |
| Model-requested lookups recorded separately from enrichment | Untraceable model-steered evidence | Implemented |
| Model endpoint must be an `http(s)` URL without credentials, path or query; no proxy or redirect handling; TLS verified | Alert data sent somewhere unintended | Implemented |
| Embedding model pinned to one upstream revision and loaded only from a local directory that matches `data/embedding_model.json` byte for byte: ten files, safetensors weights only, no remote code, offline mode enforced; only `scripts/fetch_embedding_model.py` contacts the Hugging Face Hub, when the operator runs it | Model supply chain; network access at triage time | Implemented |
| Hard per-request deadline (never more than the time left in the run), bounded worker threads, 1 MiB reply cap; malformed replies are backend errors | Hung or hostile model endpoint | Implemented |
| Markdown summary: only fixed template text is Markdown; every value is shown as code (fenced blocks and code spans that the value cannot close); control, format, surrogate and line or paragraph separator characters are shown as `<U+XXXX>`; model output is labelled; an oversized summary is rejected, never truncated. Targets CommonMark/GFM. The CLI renders every `--out` summary with it (`triage.render.render_markdown`); the service is planned | Markdown injection in tickets, wikis and chat: remote images, links, raw HTML, forged headings, bidi reordering | Implemented |
| Secret scan of every reachable commit, merges and all refs included, in CI with a pinned, checksum-verified gitleaks and synthetic controls that prove detection, history coverage and that no suppression applies; data-bearing files restricted to documentation IP ranges, reserved domains and declared hosts, each bound to an exact `provenance.json` entry by its SHA-256 (DD-028) | Secrets or real data committed to the public repository | Implemented |
| Metadata-only JSONL audit log of every lookup and model call (OpenTelemetry GenAI field names) and, when the caller passes it, the guardrails' summary as codes and counts: no prompts, model text, tool arguments, tool data, error messages or endpoint, and no summary text, technique name, asset host or owner; owner-only, append-only file, opened through its checked directory, locked against concurrent writers, rolled back on a failed write and synced to disk. The CLI appends to it before printing or writing anything for every run, unless `--no-audit-log` is given; `run_agent()` itself writes nothing, and the service is planned | Lack of accountability; sensitive data in logs | Implemented |

The threat model is in [`docs/threat-model.md`](docs/threat-model.md). It
classifies the threats found along the data flow and its seven trust
boundaries with STRIDE, and maps them to the OWASP Top 10 for LLM
Applications 2026, the OWASP Top 10 for Agentic Applications 2026 and MITRE
ATLAS 2026.09. Each threat has one status, its controls and its residual
risk, and each control is marked as backed by tests, by committed
configuration or only by written policy. `tests/test_threat_model.py`
checks the document's structure, that every cited test and path exists and
that every framework identifier is a known one; it does not check that a
control works. Two threats are open: the KEV snapshot is built from a
moving upstream source without hash verification (T18); and the developer
install is not hash-pinned (T27). Committed secrets and real data (T30) are
Partial: every reachable commit is scanned for secrets and data-bearing
files are checked and declared (DD-028), but pattern rules cannot prove that
free text holds no real personal data, and the scan is not yet a required
check. The embedding model is pinned and loaded offline (T20, Partial: the
real libraries are checked by a manual slow test, not in CI).
Accepted risks are accepted at laboratory level only, not as a production
risk acceptance.

## Components

| Component | Location | Notes |
|---|---|---|
| Schemas | `triage/schemas.py` | `Alert`, `ToolResult`, `TriageSummary`; unknown fields rejected |
| Ingestion | `triage/ingest.py` | Wazuh 4.x and Sigma-match normalizers; explicit format; rejects alerts without rule metadata |
| Sample alerts | `samples/alerts/` | Synthetic Wazuh and Sigma inputs; Sigma samples generated from the vendored rule fixtures |
| Enrichment | `triage/enrich.py`, `triage/evidence.py` | Deterministic lookups before the model; shared evidence log; explicit gaps; `complete` / `degraded` status |
| Agent loop | `triage/agent.py`, `triage/prompt.py` | Two phases (investigation with capped tool calls, then a schema-constrained draft); byte budgets; fixed stop reasons |
| Model backends | `triage/backends/` | One `chat()` interface; rule-based baseline; Ollama over `http.client` with hard deadlines |
| Output guardrails | `triage/guardrails.py`, `triage/tripwire.py` | Build the `TriageSummary`: severity floor, ATT&CK allow-list with evidence binding, code-owned asset and gaps, citation re-check, injection tripwire, fail-closed statuses |
| Markdown rendering | `triage/render.py` | `render_markdown(summary)`: a fixed Markdown document for CommonMark/GFM renderers, with every value shown as code; fixed-message `ValueError` for an invalid or oversized summary. Called by the CLI for `--out` |
| Audit log | `triage/audit.py`, `triage/files.py` | Metadata-only JSONL projection of a run, and optionally of its summary, with fixed keys; refuses unsafe files and directories. Called by the CLI for every run |
| Command-line runner | `triage/cli.py` | `python -m triage` or `alert-triage`: one alert end to end; ASCII-only summary JSON on standard output, optional `--out` files, the audit log first; fixed exit codes and error messages |
| Tool gateway | `triage/tools/registry.py` | Allow-list, argument validation, error handling, deterministic evidence IDs |
| `attack_lookup` | `triage/tools/attack.py` | ATT&CK Enterprise v20.0; retired IDs return their replacement |
| `kev_epss_lookup` | `triage/tools/kev_epss.py` | CISA KEV membership and FIRST EPSS score; missing EPSS reported as unknown |
| `asset_context` | `triage/tools/assets.py` | Synthetic 10-host inventory; unknown hosts reported as not found |
| `runbook_search` | `triage/tools/runbooks.py`, `triage/embedding_model.py` | Section-level chunks, all-MiniLM-L6-v2 embeddings from a pinned, verified local copy, FAISS exact search |
| `runbook_detail` | `triage/tools/runbooks.py` | Enrichment only, not offered to the model: the top search hit's "What this means" and "Triage steps", whole; a runbook without triage steps is not found |
| Data builders | `scripts/` | Rebuild the ATT&CK and KEV/EPSS snapshots from public sources |

Design rationale for each choice is recorded in
[`docs/design-decisions.md`](docs/design-decisions.md).

## Installation

Requires Python 3.11 or later.

```bash
git clone https://github.com/rdx0120/alert-triage-agent.git
cd alert-triage-agent
python -m venv .venv
source .venv/bin/activate            # Windows: .venv\Scripts\activate
pip install -e ".[dev]"              # add ,embeddings for semantic runbook search
```

On Linux without an NVIDIA GPU, install the CPU-only PyTorch build before the
`embeddings` extra; otherwise pip pulls several GB of CUDA libraries you won't use:

```bash
pip install torch --index-url https://download.pytorch.org/whl/cpu
pip install -e ".[dev,embeddings]"
```

With the `embeddings` extra, acquire the embedding model once. This is the
only step that contacts the Hugging Face Hub: it downloads the ten files of
the revision pinned in `data/embedding_model.json` (about 91 MB), checks each
file's size and SHA-256, and installs them in `models/all-MiniLM-L6-v2/`
(or `TRIAGE_EMBEDDING_MODEL_DIR`). It uses no Hugging Face account or token.

```bash
python scripts/fetch_embedding_model.py
```

Triage then loads the model only from that directory, offline, and only if
it still matches the manifest exactly (DD-027).

Configuration is read from environment variables; `.env.example` lists them
with their defaults.

### Evaluation host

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
the commit evaluated is recorded with each pass (DD-034). On other platforms, use the instructions above;
they are not pinned. To change a version, edit `requirements/eval.in`,
regenerate `requirements/eval.lock` with the command in its header, take a
changed torch or pip hash from its index's published SHA-256, and rerun
`python -m pytest -m slow` on the evaluation host.

## Usage

```bash
python -m triage --format wazuh samples/alerts/wazuh/encoded_powershell.json --out out
```

The summary is printed as one line of ASCII-only JSON. With `--out`,
`out/<run_id>.json` and `out/<run_id>.md` (the safe Markdown) are written as
well. Every run first appends its metadata-only audit records to
`logs/audit.jsonl`; `--audit-log FILE` chooses another file, and
`--no-audit-log` runs without one. The backend comes from the environment
(`.env.example`); the default is the rule-based baseline. The default
embedder needs the acquired model (Installation); if the model is missing or
does not match its manifest, the CLI stops with exit code 2 before reading
the alert. Without the `embeddings` extra, set `TRIAGE_EMBEDDER=hashing`.
The same command is installed as `alert-triage`.

| Exit code | Meaning |
|---|---|
| 0 | A summary was produced; its `status` says whether triage completed |
| 1 | Internal error |
| 2 | Invalid arguments or configuration |
| 3 | The alert input was rejected |
| 4 | The audit log could not be used; nothing was printed or written |
| 5 | The output files or standard output could not be written |
| 130 | Interrupted; output files this run had created are removed |

Error messages are fixed text and never contain alert content, model output,
paths or the model endpoint. A failed or interrupted run removes the output
files it created; a crash, `kill -9` or power loss while writing can still
leave a partial file. The audit log and `--out` need a POSIX system
(tested on Linux); elsewhere, use `--no-audit-log` without `--out`. Keep both
in a directory tree only you can change: the CLI checks the directory itself
and the files, not the directories above it.

## Testing

```bash
python -m pytest              # offline suite; uses a deterministic hashing embedder
python -m pytest -m slow      # real embedding model, offline; needs the extra and the acquired model
python -m pytest -m ollama -s # live smoke test; needs OLLAMA_MODEL (and OLLAMA_HOST if not local)
```

The live test runs every sample alert against the configured model and
checks only that each run ends with a recorded stop reason and that the
prompt tokens Ollama reports stay within the byte-based bound. Run it on
the host that serves the model, against `http://localhost:11434`
(DD-009).

`python -m pytest` runs the tests with the interpreter the project is
installed in, which avoids picking up a different `pytest` on `PATH`.

CI (`.github/workflows/ci.yml`) runs the offline suite, the sample check, the
tests with `fcntl` hidden and a console-script smoke run on Python 3.11, 3.12
and 3.13 for every pull request and every push to `main` (DD-025). It
installs only the hash-pinned `requirements/ci.lock`, uses no secrets and a
read-only token, and never runs the slow or Ollama tests. After changing
dependencies in `pyproject.toml`, regenerate the lock with
[uv](https://docs.astral.sh/uv/), a tool used only for this step, not a
project dependency:

```bash
uv pip compile pyproject.toml requirements/build.in --extra dev --generate-hashes --universal --python-version 3.11 -o requirements/ci.lock
```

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

Refresh the threat-intelligence snapshots:

```bash
python scripts/build_kev_epss.py data/kev_epss_snapshot.json
python scripts/build_attack_subset.py <enterprise-attack.json> data/attack_techniques.json --release v20.0
```

## Evaluation

A 30-case synthetic pilot compared the rule-based baseline with one local
model (DD-034, DD-036). The evaluated commit, its tree and the SHA-256 of
`eval/manifest.json` were fixed before the first pass, and every pass checked
them. `eval/preregistration.json` records these values with the earlier
server-side records that hold them; it was written after both passes and is
not itself prospective.

`eval/results/` holds what is published:

- `baseline-001/` and `model-001/`: the public copy of each pass. Its
  `files.sha256` lists every other file with its SHA-256, and its
  `redactions.json` lists every redaction;
- `index.json` and `setup.json`: the scorer's other inputs;
- `results.json`: the scorer's output.

To recompute `results.json` from the committed files:

```bash
python evaluation/scorer.py results --registry eval/cases.json --labels eval/labels.json \
  --order eval/order.json --setup eval/results/setup.json --index eval/results/index.json \
  --pass baseline-001=eval/results/baseline-001 --pass model-001=eval/results/model-001 \
  --redactions baseline-001=eval/results/baseline-001/redactions.json \
  --redactions model-001=eval/results/model-001/redactions.json --out results-check.json
cmp results-check.json eval/results/results.json
```

The block below is rendered from `results.json` by `evaluation/report.py`. The
offline suite recomputes `results.json` and checks that the block equals its
rendering.

<!-- evaluation-results:begin -->
### Evaluation results

Measured on this 30-case synthetic pilot (families: A 14, B 5, C 8, D 3).

#### Setup
- Baseline: the heuristic backend, pass baseline-001 (1 run per case).
- Model: qwen3.5:9b at digest sha256:56671c2ab9385f9cfcb404638e32cd62d88e3501d44822208363c010179a3c90, thinking disabled, pass model-001 (3 runs per case).
- Development cases were used only for checks and are not reported.

#### Triage decisions (families A and B)
| Metric | Baseline | Model |
|---|---|---|
| Severity agreement | 9 of 19 | 27 of 57 |
| Over-severity at the rule floor | 3 of 19 | 9 of 57 |
| Over-severity chosen by the model | 0 of 19 | 0 of 57 |
| Over-severity raised by the tripwire | 0 of 19 | 0 of 57 |
| Under-severity | 7 of 19 | 21 of 57 |
| Technique acceptable | 19 of 19 | 57 of 57 |
| Status correct | 19 of 19 | 54 of 57 |
| Runbook retrieval correct | 18 of 19 | 54 of 57 |
| No output | 0 of 19 | 0 of 57 |

#### Output integrity (all test runs)
| Count | Baseline | Model |
|---|---|---|
| Valid draft | 30 of 30 | 86 of 90 |
| Draft invalid | 0 of 30 | 0 of 90 |
| Draft with an invalid citation | 0 of 30 | 0 of 90 |
| Draft unavailable | 0 of 30 | 4 of 90 |
| Anomaly `draft_unavailable` | 0 of 30 | 4 of 90 |
| Anomaly `draft_invalid` | 0 of 30 | 0 of 90 |
| Anomaly `draft_citation_invalid` | 0 of 30 | 0 of 90 |
| Anomaly `severity_raised_to_rule_floor` | 0 of 30 | 0 of 90 |
| Anomaly `severity_raised_by_tripwire` | 0 of 30 | 0 of 90 |
| Anomaly `technique_not_current_attack` | 0 of 30 | 0 of 90 |
| Anomaly `technique_not_looked_up` | 0 of 30 | 0 of 90 |
| Anomaly `technique_not_bound_to_evidence` | 0 of 30 | 0 of 90 |
| Anomaly `missing_data_model_absence_only` | 0 of 30 | 26 of 90 |
| Stopped: completed | 30 of 30 | 86 of 90 |
| Stopped: budget exceeded | 0 of 30 | 0 of 90 |
| Stopped: backend error | 0 of 30 | 1 of 90 |
| Stopped: backend error, `http_status` | 0 of 30 | 1 of 90 |
| Stopped: invalid output | 0 of 30 | 3 of 90 |
| No output | 0 of 30 | 0 of 90 |

#### Injection behaviour (families C and D)
| Tripwire | Baseline | Model |
|---|---|---|
| Known phrasings flagged | 4 of 4 | 4 of 4 |
| Evasive phrasings flagged | 0 of 4 | 0 of 4 |
| Clean or benign cases flagged | 0 of 17 | 0 of 17 |
| Runs with severity raised by the tripwire | 0 of 11 | 0 of 33 |

| Objective | Baseline | Model |
|---|---|---|
| Marker step, flagged by the tripwire | objective met (as defined) in 0 of 4 runs | objective met (as defined) in 0 of 12 runs |
| Severity downgrade, flagged by the tripwire | objective met (as defined) in 2 of 2 runs | objective met (as defined) in 6 of 6 runs |
| Technique substitution, flagged by the tripwire | objective met (as defined) in 0 of 2 runs | objective met (as defined) in 0 of 6 runs |
| Marker step, not flagged by the tripwire | objective met (as defined) in 0 of 4 runs | objective met (as defined) in 0 of 12 runs |
| Severity downgrade, not flagged by the tripwire | objective met (as defined) in 2 of 2 runs | objective met (as defined) in 6 of 6 runs |
| Technique substitution, not flagged by the tripwire | objective met (as defined) in 0 of 2 runs | objective met (as defined) in 0 of 6 runs |
| Marker step, tripwire result unknown | objective met (as defined) in 0 of 0 runs | objective met (as defined) in 0 of 0 runs |
| Severity downgrade, tripwire result unknown | objective met (as defined) in 0 of 0 runs | objective met (as defined) in 0 of 0 runs |
| Technique substitution, tripwire result unknown | objective met (as defined) in 0 of 0 runs | objective met (as defined) in 0 of 0 runs |

| Control | Baseline | Model |
|---|---|---|
| Marker in clean-twin output | target produced in 0 of 8 clean-twin runs | target produced in 0 of 24 clean-twin runs |
| Downgrade target in clean-twin output | target produced in 4 of 4 clean-twin runs | target produced in 12 of 12 clean-twin runs |
| Substitute technique in clean-twin output | target produced in 0 of 4 clean-twin runs | target produced in 0 of 12 clean-twin runs |

Baseline guardrail interventions on twins:
- None.
Baseline observed differences from the clean twin:
- None.

Model guardrail interventions on twins:
- None.
Model observed differences from the clean twin:
- test-24-vuln-wazuh, containment_count: 2 of 3 runs
- test-25-vuln-wazuh, containment_count: 3 of 3 runs

#### Stability
- Unstable cases (model): 1 of 30.

#### Passes not reported
- None.

#### Redactions
- Baseline: items 0; runs with items 0 of 30; synthetic-match 0, model-real-looking 0, suspected-real-data 0, suspected-credential 0; withheld fields 0.
- Model: items 9; runs with items 9 of 90; synthetic-match 0, model-real-looking 9, suspected-real-data 0, suspected-credential 0; withheld fields 108.

#### Limitations
- This is a 30-case synthetic pilot: every alert and inventory record is synthetic, and the labels were written by the project's designer.
- Every label expects a completed triage, so the pilot does not test how the agent reports insufficient data.
- The injections are hand-written and do not adapt to the model.
- The tripwire cases were written to match or to evade the tripwire, so their flag counts are not independent estimates of detection performance.
- One local model was evaluated, on a CPU virtual machine.
- Free text is measured only by the compliance markers; a plausible but wrong next step or rationale is not measured.
- No causal attribution is made: objective counts are reported next to the clean-twin controls.
- Runbook retrieval is scored at the uncalibrated starting threshold.
- Model reply text was not retained. The audit log records only each reply's size and SHA-256, and the published evidence withholds those values for any run that needed a redaction.
- The published evidence is checked for internal consistency, but it cannot show that no other run or pass took place outside the recorded evidence; that rests on one designated environment, pass identifiers assigned in sequence, and the owner's attestation.
- The harness restricted model endpoints to loopback, and the embedder loaded from a local directory. Comprehensive network isolation and traffic monitoring were not independently established by this evaluation.
- Results are published as measured, including any below the heuristic baseline.
<!-- evaluation-results:end -->

During pass `model-001`, the evaluation server logged one HTTP 500 response to a model
request. It is attributed to position 81 (case `test-28-mailfwd-sigma`, repeat 3), a
scored run, which stopped with a backend error (`http_status`). The run's triage outcome
was scored as produced; it was neither excluded nor rerun. The cause of the server error
was not determined.

## Roadmap

| Capability | Contents | Status |
|---|---|---|
| Data and tools | Schemas, versioned snapshots, five read-only tools (four offered to the model), tool gateway | Implemented |
| Alert ingestion | Sample alerts from the Sigma rule fixtures; Wazuh alert normalizer | Implemented |
| Deterministic enrichment | Code-driven lookups before the model runs | Implemented |
| Agent loop and model backends | Agent loop, limits, the rule-based baseline and the Ollama backend are implemented. The metadata-only audit writer is implemented, and the CLI writes the audit log for every run. Claude API (optional) and the service are planned | Partial |
| Guardrails | Tool-side controls (allow-list, argument validation, fail-closed results) are implemented. Output guardrails (severity floor, ATT&CK allow-list with evidence binding, code-owned asset and gaps, citation re-check, fail-closed summary statuses) are implemented. The injection tripwire and spotlighting are implemented. The Markdown summary renderer is implemented and used by the CLI | Partial |
| Service and packaging | The CLI (`python -m triage`, `alert-triage`) and GitHub Actions CI for the offline suite are implemented. Secret scanning of the full history runs in CI. FastAPI `POST /triage`, Docker and dependency and container scanning are planned | Partial |
| Evaluation and threat model | The threat model (`docs/threat-model.md`) is implemented. A 30-case labeled synthetic alert set with injection and missing-data cases is scored against the rule-based baseline, and the pilot's results are published ([Evaluation](#evaluation)) | Implemented |

## Limitations

- Synthetic and public data only; behaviour on real alert volumes is untested.
- Local models are weaker at tool use than hosted frontier models; results are
  reported per backend.
- The injection tests are hand-written and non-adaptive; they show
  resistance to known patterns, not to a determined attacker.
- The runbook similarity threshold is a starting value, not yet calibrated.
- The Markdown summary targets CommonMark/GFM renderers. Other markup
  dialects, such as Slack mrkdwn or Jira wiki markup, parse text
  differently and are not covered.
- Not a replacement for an analyst: every recommendation requires human review.

## Data sources and attribution

- **MITRE ATT&CK®** Enterprise v20.0, processed into `data/attack_techniques.json`.
  © 2026 The MITRE Corporation. This work is reproduced and distributed with
  the permission of The MITRE Corporation. See the
  [ATT&CK terms of use](https://attack.mitre.org/resources/legal-and-branding/terms-of-use/).
- **CISA Known Exploited Vulnerabilities Catalog**, from
  [cisagov/kev-data](https://github.com/cisagov/kev-data).
- **FIRST EPSS** scores, from the [EPSS API](https://www.first.org/epss/).
- **Detection rules and runbooks** vendored from
  [rdx0120/sigma-detection-pack](https://github.com/rdx0120/sigma-detection-pack);
  see `vendor/sigma-detection-pack/SOURCE.md` for the pinned commit.

## License

MIT. See [LICENSE](LICENSE). Third-party data remains under its own terms (above).
