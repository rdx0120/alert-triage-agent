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

> **Status:** the command-line runner is this version's deliverable. It
> takes one alert end to end through every stage in the diagram below, each
> implemented and tested ([Components](#components)); the Ollama backend's
> tests use a simulated server. A web service, a container image and a
> Claude API backend are future enhancements ([Roadmap](#roadmap)).
> Measured results of a 30-case synthetic evaluation pilot are under
> [Evaluation](#evaluation).

**Scope.** Lab project. All alerts, hosts and inventory data are synthetic;
threat-intelligence data comes from public sources. It is not a production
service.

## Why I built this

Working with Wazuh got me interested in what happens after an alert fires.
There's a lot to piece together before you know what deserves a closer look.
I wanted to see if a local model could help pull that context together while
making it easy to check where its conclusions came from.

That's the part I cared about most. If the model flags something, I want to be
able to follow it back to the evidence and decide for myself.

## What I learned

One question I wanted to answer was whether a local model could make better
severity decisions than a simple set of rules.

In the [30-case synthetic evaluation](#evaluation), Qwen3.5 9B and the
rule-based baseline matched the expected severity at the same rate (27 of 57
and 9 of 19 scored runs). The model underestimated severity in 21 of 57
runs, the same rate as the baseline (7 of 19). Its prompt gave no explicit
severity policy, and every valid draft retained the detection rule's level.

That finding helped shape the current design. Severity is now calculated in
code from the rule's level, asset context and known exploitation data
([DD-039](docs/design-decisions.md#dd-039-the-summarys-severity-is-the-policys-explained-by-the-template-then-the-tripwire)).

The injection tests revealed another limitation. All 12 downgrade attempts
reached their target, but so did their clean counterparts. I couldn't
attribute the outcome to the injection.

These results predate the current severity policy.

## A five-minute tour

**1. Follow one Wazuh alert.** The [walkthrough](docs/walkthrough.md) runs
the sample alert `samples/alerts/wazuh/encoded_powershell.json` through the
command-line runner with the rule-based baseline, so no model is needed. The
summary labels it T1059.001 (PowerShell) and cites two sources: the rule's
own ATT&CK tag and the lookup `attack_lookup:dd0dec970c683a56`. Filtering the
audit log by the run's ID shows that lookup ran in that run, and repeating
it against the local ATT&CK snapshot shows what it returns. That traces the
label to the detection rule's mapping; it does not show that PowerShell
actually ran on the host. The walkthrough has every command and its output,
so you can follow it by reading or run it yourself.

**2. See why a finding needs a citation (DD-019).** A model can name any
technique, so code decides which ones the summary keeps. A technique stays
only if it is current in the local ATT&CK snapshot, was looked up and shown
in this run, and is cited by its lookup or the rule's tags; otherwise the
rule's own technique is used and the rejection is recorded as an anomaly.
The reasoning is in
[DD-019](docs/design-decisions.md#dd-019-output-guardrails-turn-a-run-into-a-summary-and-code-has-the-last-word),
the check in [`triage/guardrails.py`](triage/guardrails.py) and its tests in
[`tests/test_guardrails.py`](tests/test_guardrails.py).

**3. Follow a severity raise.** Steps 5 to 8 of the walkthrough run the
Log4Shell sample. The rule says `high`; the summary says `critical`, with
origin `policy`, and cites `asset_context:cfcc5c29c26527dd` (an
internet-facing host of critical importance) and
`kev_epss_lookup:00270fc4a5c52b30` (CVE-2021-44228 is in CISA KEV). Each
factor gets a sentence written by code, and replaying the two lookups shows
the values it states. Severity is calculated in code because it decides
what an analyst looks at first: a fixed policy over trusted lookups gives
the same answer every time, cannot be argued down by alert text, and can be
checked line by line (DD-039). A model is still useful for the parts that
need reading rather than arithmetic, such as proposing a technique or next
steps from the alert and runbooks, and those parts stay labelled as model
output and bound to their evidence.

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
 │                             │  severity policy · injection tripwire ·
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
| Model output | Untrusted | Schema-validated draft (`ModelDraft`); every finding lists sources, and a draft is accepted only if each cited evidence ID was shown to the model in this run and each cited alert field is present (missing-data findings may cite absence). The output guardrails then re-check every citation, bind a technique to its own lookup, set severity from code (never from the draft) and take asset facts and gaps from code; whether free text follows from its sources is not checked |

## Security controls

Each row is a summary. Where a row names a decision record (DD-nnn), the full
mechanism and its limits are in [`docs/design-decisions.md`](docs/design-decisions.md).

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
| Enrichment lookups take arguments only from rule metadata and allow-listed identifiers, never alert text; the runbook query is built from the ATT&CK lookup results, and the runbook detail's file name from the runbook search's result (DD-012, DD-031) | Attacker text choosing lookups or retrieved guidance | Implemented |
| The enrichment-only runbook detail is not offered to the model, and a model call that names it is refused before the evidence log | The model reaching a tool it was not given | Implemented |
| "Not found" recorded as a gap; a failed lookup marks the enrichment degraded | Broken lookups read as "nothing found" | Implemented |
| Runbook retrieval with a minimum similarity score | Irrelevant context presented as guidance | Implemented |
| Spotlighting (datamarking): untrusted alert text is marked in the prompt, and the system prompt says marked text is data (DD-021) | Indirect prompt injection | Implemented |
| Injection tripwire: alert text addressed to an AI system sets `injection_suspected`, lists the signals and raises severity to at least high (DD-020) | Alerts that address the model | Implemented |
| Severity policy: code sets severity from the detection rule's level, raised one level for a high-value asset and one for a CVE in KEV, capped at critical; never below the rule's level, and the draft's severity is not used. If the policy cannot be calculated, severity is the rule's level and flagged (DD-039). Limitation: the policy trusts the host and CVE the alert names, so a wrong host or CVE can raise severity by up to two levels and cost an analyst time on an unnecessary escalation | Injection downgrading an alert | Implemented |
| Draft citations restricted to evidence shown in this run and checked before a draft is accepted; unknown-tool errors and evidence left out of the prompt are not citable | Fabricated provenance | Implemented |
| ATT&CK allow-list on output: a technique must be current in the local ATT&CK snapshot, looked up and shown in this run, and cited by its lookup or the rule's tags; otherwise the rule's technique is used and the rejection flagged (DD-019) | Hallucinated findings | Implemented |
| Citation relevance: technique claims are bound to their evidence and asset facts and enrichment gaps come from code; whether free text follows from its sources is measured in evaluation | Unsupported claims | Partial |
| Model-call, tool-call and time limits; prompts bounded in bytes so they fit the context window, with output space reserved; investigation turns limited to 384 output tokens | Unbounded consumption; silent context truncation | Implemented |
| Model-requested lookups recorded separately from enrichment | Untraceable model-steered evidence | Implemented |
| Model endpoint must be an `http(s)` URL without credentials, path or query; no proxy or redirect handling; TLS verified | Alert data sent somewhere unintended | Implemented |
| Embedding model pinned, verified file by file and loaded offline from a local copy; only `scripts/fetch_embedding_model.py`, run by the operator, contacts the Hugging Face Hub (DD-027) | Model supply chain; network access at triage time | Implemented |
| Hard per-request deadline (never more than the time left in the run), bounded worker threads, 1 MiB reply cap; malformed replies are backend errors | Hung or hostile model endpoint | Implemented |
| Markdown summary: a fixed template in which every value is shown as code; control, format, surrogate and line or paragraph separator characters are shown as `<U+XXXX>`; model output is labelled; an oversized summary is rejected, never truncated. Targets CommonMark/GFM (DD-022) | Markdown injection in tickets, wikis and chat: remote images, links, raw HTML, forged headings, bidi reordering | Implemented |
| Secret scan of every reachable commit in CI, with a pinned, checksum-verified gitleaks and synthetic controls; data-bearing files restricted to documentation IP ranges, reserved domains and declared hosts, each bound to its `provenance.json` entry by SHA-256 (DD-028) | Secrets or real data committed to the public repository | Implemented |
| Metadata-only JSONL audit log of every lookup and model call and, when the caller supplies it, the guardrails' summary as codes and counts: no prompts, model text, tool arguments or data, error messages, endpoint or summary text. Owner-only, append-only, locked and synced; the CLI writes it first for every run unless `--no-audit-log` is given (DD-018, DD-023, DD-024) | Lack of accountability; sensitive data in logs | Implemented |

The threat model is in [`docs/threat-model.md`](docs/threat-model.md).

- **Method:** STRIDE along the data flow and its seven trust boundaries,
  mapped to the OWASP Top 10 for LLM Applications 2026, the OWASP Top 10 for
  Agentic Applications 2026 and MITRE ATLAS 2026.09.
- **Per threat:** one status, its controls and its residual risk. Each
  control is marked as backed by tests, by committed configuration or only
  by written policy.
- **What is checked:** `tests/test_threat_model.py` checks the document's
  structure, that every cited test and path exists and that every framework
  identifier is a known one. It does not check that a control works.
- **Open:** none.
- **Partial:**
  - poisoned reference data (T18): the KEV snapshot is built from one
    upstream commit with its source hash verified and recorded, but
    snapshots and runbooks are not verified when loaded and EPSS has no hash
    to check;
  - compromised dependencies (T27): CI and the developer install use the
    hash-pinned lock, but the optional `embeddings` extra is pinned only on
    the evaluation host's platform;
  - committed secrets and real data (T30): every reachable commit is scanned
    for secrets, the scan and the tests are required checks on `main`, and
    data-bearing files are checked and declared (DD-028), but pattern rules
    cannot prove that free text holds no real personal data;
  - the embedding model is pinned and loaded offline (T20), but the real
    libraries are checked by a manual slow test, not in CI.
- **Accepted risks** are accepted at laboratory level only, not as a
  production risk acceptance.

## Components

| Component | Location | Notes |
|---|---|---|
| Schemas | `triage/schemas.py` | `Alert`, `ToolResult`, `TriageSummary`; unknown fields rejected |
| Ingestion | `triage/ingest.py` | Wazuh 4.x and Sigma-match normalizers; explicit format; rejects alerts without rule metadata |
| Sample alerts | `samples/alerts/` | Synthetic Wazuh and Sigma inputs; Sigma samples generated from the vendored rule fixtures |
| Enrichment | `triage/enrich.py`, `triage/evidence.py` | Deterministic lookups before the model; shared evidence log; explicit gaps; `complete` / `degraded` status |
| Agent loop | `triage/agent.py`, `triage/prompt.py` | Two phases (investigation with capped tool calls, then a schema-constrained draft); byte budgets; fixed stop reasons |
| Model backends | `triage/backends/` | One `chat()` interface; rule-based baseline; Ollama over `http.client` with hard deadlines |
| Output guardrails | `triage/guardrails.py`, `triage/tripwire.py` | Build the `TriageSummary`: severity policy with a code-written explanation, ATT&CK allow-list with evidence binding, code-owned asset and gaps, citation re-check, injection tripwire, fail-closed statuses |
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
python -m pip install --require-hashes --no-deps -r requirements/ci.lock
python -m pip install --no-deps --no-build-isolation -e .
python -m pip check
```

This is the install CI uses. Every package, the build backend included, is
pinned by version and SHA-256, so pip installs only the files that were
reviewed and tested. It covers the CLI and the offline test suite. Without
the optional embedding model, set `TRIAGE_EMBEDDER=hashing`, the offline
stand-in for runbook search.

For semantic runbook search, the `embeddings` extra adds sentence-transformers
and PyTorch. On CPython 3.12 on Linux x86_64, install it hash-pinned from the
evaluation host's locks in a fresh virtual environment
([`docs/development.md`](docs/development.md#evaluation-host)). Elsewhere it
is not hash-pinned; after the commands above, install the CPU-only PyTorch
build first, or pip pulls several GB of CUDA libraries you won't use:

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
with their defaults. The pinned environment the evaluation ran in is
described in [`docs/development.md`](docs/development.md#evaluation-host).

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
The same command is installed as `alert-triage`. For a worked example that
follows one finding in the summary back to its evidence, see
[`docs/walkthrough.md`](docs/walkthrough.md).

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
read-only token, and never runs the slow or Ollama tests. A second job scans
every reachable commit for secrets (DD-028).

Regenerating the locks, refreshing the threat-intelligence snapshots and the
details of the secret scan are in [`docs/development.md`](docs/development.md).

## Evaluation

A 30-case synthetic pilot compared the rule-based baseline with one local
model (DD-034, DD-036). The evaluated commit, its tree and the SHA-256 of
`eval/manifest.json` were fixed before the first pass, and every pass checked
them. `eval/preregistration.json` records these values with the earlier
server-side records that hold them; it was written after both passes and is
not itself prospective.

The pilot measured the severity behaviour of the evaluated commit: the
draft's severity, never below the rule's level. Severity has since been set
by a code policy (DD-039), so the severity results below describe that
earlier behaviour, not the current one.

### What the pilot showed

On the scored severity cases (families A and B), the baseline agreed with
the labelled severity in 9 of 19 runs and the model in 27 of 57, exactly the
same proportion. The injection results need their clean twins to be read:
each injection case has a twin that differs only in its attacker-writable
fields. The severity-downgrade objective was met in all 12 model runs on
downgrade injections (6 the tripwire flagged, 6 it did not), and the same
downgrade target appeared in all 12 model runs on their clean twins; for the
baseline, 4 of 4 and 4 of 4. Those observations alone cannot attribute the
downgrade to the injection. Both findings are from the tables below.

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

`evaluation/scorer.py` is the scorer the pilot was scored with, frozen with
these results. Severity has since been set by the policy (DD-039), so a
later evaluation uses `evaluation/scorer_v2.py`, which takes the same
arguments and also counts over-severity raised by the policy and the policy
fallback (DD-040). Run on the files above, it gives the same counts.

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
| Agent loop and model backends | Agent loop, limits, the rule-based baseline and the Ollama backend. The metadata-only audit writer; the CLI writes the audit log for every run | Implemented |
| Guardrails | Tool-side controls (allow-list, argument validation, fail-closed results). Output guardrails (severity policy with a code-written explanation, ATT&CK allow-list with evidence binding, code-owned asset and gaps, citation re-check, fail-closed summary statuses). The injection tripwire and spotlighting. The Markdown summary renderer, used by the CLI | Implemented |
| Command line and CI | The CLI (`python -m triage`, `alert-triage`). GitHub Actions CI for the offline suite, from a hash-pinned lock, and secret scanning of the full history | Implemented |
| Evaluation and threat model | The threat model (`docs/threat-model.md`). A 30-case labeled synthetic alert set with injection and missing-data cases, scored against the rule-based baseline, with the pilot's results published ([Evaluation](#evaluation)). A policy-aware scorer for later evaluations (DD-040) | Implemented |

Future enhancements, not part of this version: a FastAPI `POST /triage`
service, a Docker image with container scanning, a Claude API backend, and
dependency vulnerability scanning.

## Limitations

- Synthetic and public data only; behaviour on real alert volumes is untested.
- Local models are weaker at tool use than hosted frontier models; results are
  reported per backend.
- The injection tests use hand-written, non-adaptive cases, and the findings
  are limited to those cases.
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
