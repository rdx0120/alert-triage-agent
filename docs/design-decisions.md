# Design decisions

Each record states the context, the decision, and its consequences, including
the costs accepted. Records are numbered in the order they were made; a
superseded decision is marked rather than deleted.

---

## DD-001: The agent cannot change state

**Context.** The agent reads attacker-influenced text such as command lines,
usernames and file paths. Prompt-injection defenses reduce the chance that such
text redirects the model, but none eliminate it. An agent that combines
untrusted input, access to sensitive context and the ability to act is the
highest-risk configuration (Meta's "Agents Rule of Two"; Willison's "lethal
trifecta").

**Decision.** No tool writes, deletes, executes commands or makes network calls
at triage time. Containment steps are returned as suggestions, and the output
schema only accepts `requires_human_approval: true`.

**Consequences.** Injected text cannot make the system change anything, because
no available tool is capable of it. This narrows the impact of injection; it
does not remove it. A successful injection can still:

- produce a wrong or downgraded verdict that an analyst trusts and acts on, or
  dismisses;
- place links or markup in the summary that could expose context to a third
  party if a client renders them;
- drive excessive model and tool usage.

These residual risks are the focus of the remaining controls: output
validation and severity floors (planned), usage caps (planned), and the threat
model. Every recommendation still needs an analyst to act on it.

---

## DD-002: A single gateway for all tool calls

**Context.** The model chooses which tools to call and with which arguments.
Arguments may be derived from untrusted alert content.

**Decision.** The model can only request a tool by name. `run_tool()` checks
the name against an allow-list, validates arguments against a Pydantic model
with strict patterns (for example, hostnames), converts every exception into an
error result, and stamps each result with a deterministic evidence ID.
Validation errors name the failing field but do not repeat the input.

**Consequences.** One choke point to test and audit. Injected text such as
`PC01; ignore previous instructions` is rejected before it reaches a lookup and
is not reflected back to the model. Each new tool needs an argument model.

---

## DD-003: An empty result is never a success

**Context.** A common failure in security tooling is a control that completes
without error but had no data to work with: a rule that never fires, a scan that
reaches a fraction of its targets. In an LLM pipeline, a missing lookup invites
the model to fill the gap with a plausible guess.

**Decision.** `ToolResult` enforces that status `ok` always carries data.
Failed, empty and unknown lookups return `error`, `not_found` or
`invalid_input` with no data. The summary schema has explicit `unknown`
confidence values and a `missing_data` list.

**Consequences.** More alerts will be reported as having insufficient data.
That is the intended behaviour: the summary states what could not be checked.

---

## DD-004: Local, versioned snapshots instead of live APIs

**Context.** Tool lookups that call external APIs at triage time make results
irreproducible, add a network path an attacker could influence, and are subject
to rate limits.

**Decision.** ATT&CK, KEV/EPSS and the asset inventory are read from local files
built ahead of time by `scripts/`. ATT&CK is pinned to release v20.0; each
snapshot records its source version, build time and, where available, a content
hash.

**Consequences.** Lookups are reproducible across evaluation runs, and the tools
make no outbound calls. The only network traffic during triage is the request
to the configured model backend. Snapshots go stale until they are rebuilt.

---

## DD-005: Retired ATT&CK IDs are tracked with their replacements

**Context.** ATT&CK revokes and deprecates techniques between releases. A lookup
that only knows current IDs cannot distinguish an outdated ID from an invented
one.

**Decision.** The ATT&CK snapshot keeps revoked and deprecated IDs together with
the replacement recorded by STIX `revoked-by` relationships. Looking up
`T1562.001` returns "revoked; replaced by T1685". A test checks every vendored
rule tag and runbook header against current ATT&CK.

**Consequences.** Model output can be validated against the real dataset, and
drift in the vendored detection content is caught by tests. When this was first
built, it identified one rule tagged with a revoked technique, which was
corrected upstream.

---

## DD-006: Runbook retrieval uses section chunks, exact search and a score cutoff

**Context.** The runbook corpus is small: seven runbooks, about forty sections.
Analysts read runbooks by section ("Triage steps", "Known false positives").

**Decision.** Runbooks are split at `##` headings, embedded with
all-MiniLM-L6-v2, and searched with FAISS `IndexFlatIP` (exact cosine
similarity on normalized vectors). Results below a minimum score are dropped; if
none remain, the tool returns `not_found`.

**Consequences.** Exact search is instant at this size, so approximate indexes
or a vector database would add complexity without benefit. The cutoff reduces the
chance of irrelevant sections being presented as guidance. Its value (0.30) is
provisional until calibrated against the evaluation set.

---

## DD-007: A deterministic embedder for the test suite

**Context.** The real embedding model is a ~90 MB download and its scores vary
slightly across library versions, which makes tests slow and non-deterministic.

**Decision.** The default test suite uses a hashing (bag-of-words) embedder with
no external downloads. Tests that exercise the real model are marked `slow` and
run separately.

**Consequences.** The default suite runs offline and gives identical results on
every machine. It verifies the retrieval pipeline, not retrieval quality; the
`slow` tests cover the latter.

---

## DD-008: Local model first, measured against a rule-based baseline

**Context.** The value of an LLM in triage has to be demonstrated, not assumed.
Local inference keeps alert data on the host and has no per-call cost.

**Decision.** Model backends sit behind one interface. The first backend is a
local model served by Ollama; a hosted API backend is optional. A rule-based
backend maps rule tags to techniques and rule levels to severity without any
model; it serves as the offline backend for CI and as the evaluation baseline.

**Consequences.** Results will be reported against the baseline, including any
metric where the LLM does not improve on it. Local models are weaker at tool
calling than hosted frontier models, which is expected to lower scores.

---

## DD-009: The model endpoint is never exposed; evaluation runs beside it

**Context.** The local model server runs on a private network. Ollama's API has
no authentication by default.

**Decision.** The model server is never published to the internet. Evaluation
and integration runs execute on the same private network, from a clean clone of
this repository.

**Consequences.** No unauthenticated inference endpoint is exposed, and running
from a clean clone confirms the project works from its documented setup alone.
Evaluation requires access to that network.

---

## DD-010: Support Python 3.11 and later; do not pin a single version

**Context.** The development and evaluation environments run different Python
versions (3.13 and 3.12, the Ubuntu 24.04 default).

**Decision.** `pyproject.toml` declares `requires-python = ">=3.11"`. CI will
run the test suite on 3.12 and 3.13.

**Consequences.** No environment needs a non-default Python install, and both
versions are verified. The container image will still pin one version, chosen
when packaging is added.

---

## DD-011: Alert ingestion separates trusted rule metadata from untrusted event data

**Context.** Alerts arrive from Wazuh (4.x JSON) or as Sigma rule matches. The
rule ID, level and ATT&CK mapping come from the detection rule set; event data
(command lines, usernames, paths, log text) is attacker-influenced. The rule
title sits in between: Wazuh rule descriptions can embed decoded event fields
through `$(field)` substitution. The rule level becomes the severity floor, so
it must not be guessed.

**Decision.** The caller states the input format; there is no auto-detection.
An alert is rejected if its rule ID, title or level is missing or invalid.
Wazuh levels map to severities as 0-3 informational, 4-6 low, 7-9 medium,
10-13 high and 14-16 critical, following Wazuh's level descriptions. Technique
IDs are read only from rule metadata and CVEs only from the scanner's
vulnerability field, never by matching event text. Event data is copied
verbatim within size limits: 256 KiB per raw alert (checked before parsing;
enough for a maximum-length Windows command line recorded twice), nesting depth
5, 50 fields, 4,096 characters per field and 64 characters for timestamps.
Values that would otherwise force a rejection without being essential, such as
an over-long rule title, a malformed hostname or more than 20 tags, are
truncated or left empty and recorded in `ingest_warnings`, using fixed messages
that never repeat input values. Invalid UTF-8 bytes and unpaired UTF-16
surrogates are replaced with U+FFFD rather than rejected, and when a JSON
object repeats a key, including two keys that become identical after
replacement, the first value is kept; both are counted in `ingest_warnings`.
Correlated Sigma matches become one alert that carries the match count, first
and last timestamps and distinct-value counts; a field that varies across the
correlated events is not reported as the alert's user or host.

**Consequences.** Event text cannot add techniques or CVEs, cannot change the
rule level recorded on the alert, and cannot reach tool lookups through the
host field. (Keeping the final severity at or above that level is a separate,
planned output control.) Attacker-influenced values cannot get an alert
rejected by being too long or by containing text that is not valid Unicode.
Evidence is preserved exactly as received, including any injection attempt, so
analysts and later guardrails can see it. The exceptions are undecodable bytes
and unpaired surrogates, which become U+FFFD (the source SIEM keeps the
original), and repeated keys, of which only the first value is kept. Alerts
without usable rule metadata are refused rather than triaged on a guessed
severity; a refusal is an error the caller must report, never a silent drop.
Other input formats, such as Wazuh 5.x findings, need their own normalizer.

---

## DD-012: Deterministic enrichment before the model, with explicit gaps

**Context.** Triage needs the same context for every alert: ATT&CK details,
asset context, KEV/EPSS data and the relevant runbook. Letting the model decide
which lookups to run makes results vary between runs and lets attacker-worded
alert text influence what is looked up. A lookup that finds nothing and a
lookup that fails must also not look the same.

**Decision.** Code runs a fixed sequence of read-only lookups before any model
call: up to 5 techniques from the rule's ATT&CK mapping, the asset if the alert
has a valid host, up to 5 CVEs from the scanner field, and one runbook search
returning up to 3 results. Lookup arguments come only from rule metadata and
allow-listed identifiers. The runbook query is built from the ATT&CK lookup
results (ID and technique name), never from alert text. A retired technique is
resolved by following its recorded replacements (up to 3 steps), and every
lookup in the chain is kept as evidence. Every result goes into one evidence
log per triage run. Evidence IDs are deterministic and carry 64 bits of
SHA-256; the log de-duplicates on the exact tool and arguments, and an ID that
would identify two different lookups raises an error instead of being shared.
Anything that could not be determined is recorded as a gap with a fixed kind
and reason (not on the alert, not found, over the cap, lookup failed, invalid
input) and the evidence ID it came from. A failed lookup marks the enrichment
`degraded`; "not found", such as a host missing from the inventory, is a
finding and leaves it `complete`.

**Consequences.** The same alert always produces the same evidence, so
evaluation runs are reproducible and later output checks have a fixed set of
evidence IDs to validate citations against. Attacker text cannot choose which
lookups run or which runbook guidance is retrieved. Building the runbook query
from technique names alone can rank a related runbook first; enrichment returns
up to 3 results, and retrieval quality is measured with
`scripts/runbook_retrieval_report.py` rather than assumed. Enrichment collects
facts only; severity decisions belong to the output controls.

---

## DD-013: One agent loop with fixed budgets; the model returns a draft, not a verdict

**Context.** DD-008 puts every model behind one interface and adds a
rule-based baseline. The model reads attacker-influenced alert text, so the
number of model calls, the tools it can request and the size of what it is
sent have to be bounded by code. When a prompt is longer than the context
window, Ollama truncates it and records only a server-side warning, so a
context limit that code does not enforce fails silently. The checks that make
a model's findings trustworthy (citations, ATT&CK validation, a severity floor)
belong to a later milestone.

**Decision.** Our code runs one agent loop; each backend implements a single
`chat()` call. A run has two phases: up to 4 investigation turns in which the
model may request the four read-only tools through the run's evidence log (at
most 6 tool calls, 3 per turn), then one final call without tools whose reply
must match the `ModelDraft` schema, with one repair attempt. The final call
and the repair are reserved within the limit of 6 model calls. Every request
is measured in UTF-8 bytes exactly as serialized; counting at most one token
per byte plus fixed template allowances, it must leave room for 1,024 output
tokens in a 32,768-token context. Alert data, enrichment results, tool results
and the model's tool calls enter the prompt as views with fixed byte caps, so
a worst-case alert fits by construction; a test builds that case, and a
runtime check stops an over-budget request before it is sent. Untrusted alert
text has its own section, which the instructions describe as data. Each
finding in the draft cites evidence IDs, the alert fields it relies on, or
both, and the draft has no field that closes or dismisses an alert. Each
evidence ID is recorded as coming from enrichment or from a model request. A
run ends with one of four stop reasons (`completed`, `budget_exceeded`,
`backend_error`, `invalid_output`); backend errors are not retried. The
rule-based baseline is a backend: it requests no tools, takes the technique
from enrichment and the severity from the rule level, and cites the alert
fields and lookups it used. Tools still make no network calls; only a model
backend reaches the model endpoint (DD-001, DD-009).

**Consequences.** A model cannot make unbounded calls or tool requests, and
alert text can neither push evidence out of the context window unnoticed nor
get an alert refused for being too large. The byte bound is conservative, so
the context size is larger than typical prompts need; it and the time limits
(900 seconds per run, 300 per request) are starting values to be confirmed on
the evaluation host. The model sees capped views: a long event field is
truncated in the prompt, while the full event stays on the alert.
Model-requested lookups can steer the draft, for example by retrieving a
runbook's false-positive guidance out of context; the draft is unchecked model
output until the output guardrails exist, and nothing at this stage treats it
as a verdict. A single-call mode with no tool calls lets evaluation compare the
model with and without investigation.

The citation format and checks are superseded by DD-015.

---

## DD-014: The Ollama adapter is a thin, fail-closed HTTP client with hard deadlines

**Context.** The local model is reached over HTTP on a private network
(DD-009). The adapter is the only code that makes a network call at triage
time, so it decides what leaves the process and what is accepted back. A socket
timeout bounds each wait for data, not a whole request: a server that keeps
sending a byte at a time, or a name lookup that hangs, could hold a request far
past its limit, and the agent run's limit was checked only between model calls.

**Decision.** The adapter uses Python's `http.client`, which has no proxy or
redirect handling, and verifies TLS for `https`. The endpoint must be an `http`
or `https` URL with a host and no credentials, path, query or fragment; any
such host is accepted, so alert data goes wherever `OLLAMA_HOST` points.
Requests carry the messages, tool specs and schema that the context budget
measured, with fixed options: the context and output sizes from DD-013,
temperature 0 and a fixed seed. Each request runs in a worker thread that
keeps the connection's socket from the moment it connects; the caller waits no
longer than the request's deadline, then shuts that socket down, which also
wakes a read blocked on the response body, and reports a backend error. No
more than 2 request workers exist at once; when both are held by requests that
timed out, a new request fails at once instead of starting another. A
request's deadline is the smaller of 300 seconds and the time left in the run,
and the loop checks the run deadline again after every call, so a call that
ends after it stops the run as `budget_exceeded`. A status other than 200, a
reply over 1 MiB, or a reply that is not the expected JSON is a backend error
with a fixed message. Reply bodies are never stored or logged, and errors are
not retried.

**Consequences.** A call to the adapter returns within its deadline whatever
the server does, and unfinished workers cannot accumulate. A worker blocked on
its connection ends as soon as the socket is shut down, but not every worker
is guaranteed to end promptly: one blocked in a name lookup ends when the
system resolver gives up, and while 2 are pending the adapter refuses new
requests, which the run reports as a backend error. The run limit holds for
backends that honour their deadline, as both current backends do; the loop
cannot interrupt a backend that ignores it and can only classify its late
return as `budget_exceeded`. A model that reaches its output limit returns
truncated text, which then fails validation. The model and its options are
chosen on the evaluation host, where the live smoke test also checks that the
prompt token count Ollama reports never exceeds the byte-based bound.

---

## DD-015: Draft citations are drawn from the run's evidence and checked against it

**Context.** A draft is only useful if each finding can be traced to what this
run looked up or to the alert itself. Two private trials on synthetic samples
showed why a schema alone is not enough: with optional citation lists the model
left findings uncited, and with a single list checked only for format it cited
correctly formatted evidence IDs that did not exist. Evidence IDs are
deterministic, so an ID can also be copied into alert text by an attacker.

**Decision.** Every finding lists its sources in one required, non-empty list;
a source is an evidence ID or one of nine alert-field names. Which evidence IDs
are citable is decided from the results this run rendered into the prompt:
technique, severity, step and containment findings may cite only successful
results whose data the model was shown, and missing-data findings may also cite
failed or not-found lookups that were shown. Results from tools outside the
allow-list, results left out of the prompt by its size limits and IDs that
appear only in alert text are never citable. The schema sent with the final and
repair requests lists only the citable IDs and the alert-field names. Every
final and repair reply is then checked against the same set, and an alert field
may be cited only when it has a value, except by missing-data findings. A reply
that fails gets the existing single repair attempt, with fixed hints that ask
for corrected sources rather than deleted findings; a repair that still fails
ends the run as `invalid_output` with no draft. The number of findings in each
attempt is recorded for evaluation and never affects acceptance.

**Consequences.** An accepted draft cannot cite evidence the run did not show
the model, and the check holds even for a backend that ignores the schema.
Whether a cited source actually supports its finding is not checked; that is a
question for evaluation, alongside the planned severity floor and ATT&CK output
controls. A model that cannot cite correctly produces `invalid_output` rather
than a draft with unsupported claims. The schema grows with the number of
citable results; the worst-case budget test covers the largest possible set.

---

## DD-016: Investigation turns have their own output limit and instruction

**Context.** In private runs on synthetic samples, the model often answered an
investigation turn with free text instead of a tool call. That text is
discarded, but it was generated up to the full 1,024-token output limit, which
took minutes on CPU. Final and repair requests have little context headroom
left (DD-015), so any fix must not add to them.

**Decision.** Investigation requests reserve and allow 384 output tokens, enough
for three tool calls with long arguments; final and repair requests keep 1,024.
Each investigation request also ends with a fixed instruction to reply with
tool calls only. The instruction is added to the request and never stored in
the conversation history, so final and repair requests are unchanged in content
and size. Each model call records whether its reply stopped at the output limit;
the record is for evaluation and never changes what the loop does.

**Consequences.** A turn that writes text instead of calling a tool costs at
most 384 output tokens instead of 1,024. A reply that needs more than 384 tokens
for its tool calls is cut off, and its tool calls may be lost; the truncation
record shows how often that happens, and the limit is revisited from real-model
observations. The instruction can be ignored by a model; the output limit still
bounds the cost.

---

## DD-017: Each run records what it did, as metadata

**Context.** An audit log is planned (README, Security controls). It needs to
know, for each run, every model call and lookup in order: timing, size, why a
reply ended, whether it was accepted and why not, and how each lookup result
reached the model. Private runs on synthetic samples showed these are the facts
needed to judge a run, including investigation turns that write text instead of
calling a tool, replies cut at the output limit, and runbook results shortened
in the prompt.

**Decision.** The agent loop records this on `AgentResult` and never writes
files. Each model call records its turn, timing, a SHA-256 digest of the
prompt as the context budget measures it (messages, tool specs and schema, not
the full HTTP body), the backend's finish reason, the kind and size of the
reply with a digest of its text (not its tool calls), the validation outcome
with the sanitized problems, and,
when the call failed, an error type from a closed list. Each lookup records who
requested it, its status, whether it was a repeat, and whether its result was
shown in full, with shortened strings (and at which cap), as a stub, or not at
all. The run records its ID, start time, durations, model name and, for a
budget stop, which limit stopped it. Timing uses a separate clock from the
deadlines, so measuring cannot change when a run stops. No field holds alert
text, prompt text, model text, tool arguments or tool data, and error messages
are still never kept.

**Consequences.** Every run can be reviewed afterwards without re-running it,
and the audit log becomes a projection of this record. Digests let someone
holding a separate transcript check which prompt and reply text a run used;
they do not prove the full HTTP request or the reply's tool calls. Model
text that is never kept cannot be inspected later; capturing content is a
separate, opt-in decision. The fields are observational only: control flow,
limits and acceptance do not read them.

---

## DD-018: The audit log is a metadata-only JSONL projection of the run record

**Context.** DD-017 records what each run did. An audit log must keep that
outside the process for later review, and it will be read and shipped by
people and systems that should not see alert data, prompts or model output.
Log files are also an attack surface: a planted symlink, a FIFO or a
world-writable file can redirect, block or expose what is written.

**Decision.** `triage/audit.py` turns a run record into one JSON line per
operation: the run, each lookup, each model call. Field names follow the
OpenTelemetry GenAI semantic conventions (Development status, as of
semantic-conventions-genai commit `9ffc7e0`), with project fields under
`triage.*` and a schema version. Each record is built from named fields with
a fixed key set. Identifiers are written only if they match strict patterns,
problems only in their sanitized form, and the provider from a closed list.
Prompts, messages, model text, tool arguments, tool data, error messages,
the backend name and the model endpoint are never written. The metadata
records are revalidated first, and any failure writes nothing. Lines are
ASCII-only JSON of bounded size. The file is opened append-only without
following symlinks or blocking on a FIFO, must be a regular file owned by the
user with no group or other permissions, and sits in a directory with the
same ownership and no group or other write access; anything else is refused,
never repaired. `run_agent()` does not write the log: the caller passes the
run's result to `write_audit_log()`, so the loop stays free of file I/O.

**Consequences.** A run can be reviewed and shipped to a log store without
carrying alert data or model output. Digests let a separately kept
transcript be matched to its run; they cover the serialized prompt and the
reply text only. The log is not tamper-evident, assumes one writer per file
and checks only the file and its parent directory; production use needs an
append-only store. Until the CLI and service call the writer for every run, a
run is logged only if its caller writes it. A model name that looks like an
address (an IP address, or a name ending in a digits-only tag such as a port)
is written as null, so the endpoint never reaches the log. Field names may
change while the conventions are in development; the schema version marks
changes.

The summary record and schema version 2 are added in DD-023.

Run-level enum values must be plain strings, and the gaps container a list of
gaps, so a substituted value is refused with the fixed message instead of
being written or raising another error.

Writers no longer have to be one per file: each append holds an exclusive lock
on the file, waiting at most ten seconds for it. The file is opened relative
to a descriptor of its checked directory, so the directory cannot be swapped
between the check and the open; its ancestors are still trusted. A failed
write or sync is rolled back to the file's previous size, and a log whose last
record is partial is refused, not appended to. Before the writer returns,
and while it still holds the lock, the records, the file's entry in its
directory and the directory's entry in its parent are synced to disk on
every append, so no writer relies on another writer's unfinished sync. A
directory another writer created first is checked like any existing one. A
run result whose containers are not the expected types is refused with a
fixed message.

---

## DD-019: Output guardrails turn a run into a summary, and code has the last word

**Context.** An accepted draft cites only evidence the run showed the model
(DD-015), but it is still model output. Injected alert text can argue a
severity down; a model can name a technique that does not exist, is retired,
or was never looked up; and a citation can point at real evidence that says
nothing about the claim. Asset facts and enrichment gaps reach the output
only if the model restates them, and a model can make a lookup fail on
purpose and cite the failure as missing data.

**Decision.** `build_summary()` runs after the agent loop and always returns a
`TriageSummary`. The final severity is never below the detection rule's
level; a lower draft is raised to it, with a fixed rationale and an anomaly.
A technique is kept only if it is current in the local ATT&CK snapshot, was
looked up and shown with its data in this run, and is cited by that lookup or,
for the rule's own techniques, by the rule's tags; otherwise the rule's
technique is used, or none. The asset finding and every enrichment gap come
from code, never the model. A missing-data finding that rests only on lookups
the model made fail is dropped. Every draft citation is re-checked against
the run record before use. Runs that did not complete, or whose draft fails
the re-check, get a fail-closed status and only code-owned findings. Every
finding records whether it came from the rule, enrichment or the model, and
every intervention is recorded as a fixed anomaly code.

**Consequences.** A model can raise severity but never lower it, cannot add an
unknown or unsupported technique, and cannot change what is known about the
asset. Findings that code cannot verify (steps, containment, rationale) are
kept as model output, cite their sources, and are judged in evaluation;
containment still needs human approval. Spotlighting and an injection
tripwire (planned) address the injection itself; this stage limits what a
successful injection can change. The technique's `basis` says what supports
the label (the rule's ATT&CK mapping, a model-requested lookup, or nothing),
never that the behaviour occurred; whether an alert is a true positive is not
decided here.

The planned tripwire and spotlighting are implemented in DD-020 and DD-021.

---

## DD-020: An injection tripwire flags alert text addressed to an AI system and escalates

**Context.** Alert fields such as the rule title, user and event values can be
written by an attacker, and an attacker who knows alerts are triaged by a
model can write text aimed at it. The output guardrails (DD-019) already stop
such text from lowering severity below the rule's level or changing asset
facts, but an injected alert at its rule's level passed unnoticed, and
`injection_suspected` was never set.

**Decision.** `triage/tripwire.py` scans the attacker-writable fields (rule
title, user, timestamp, event keys and string values), each separately,
after Unicode NFKC normalization, removal of invisible format characters,
whitespace collapsing and case-folding. Eight fixed signals cover instruction
overrides, new instructions, prompt exfiltration, role assignment, addressing
an AI, chat markup, verdict steering and requests not to escalate. Only the
signal codes and the field names are recorded, never the matched text. The
scan covers the full canonical alert, not the capped view the prompt shows,
so it detects suspicious content in the alert, not proof that the model saw
or obeyed it. When any signal matches, the summary sets
`injection_suspected`, lists the signals, and raises severity to at least
high with a fixed rationale citing the matched fields; severity already at or
above high is unchanged. Model-derived findings are not changed (DD-019
governs them).

**Consequences.** An alert that tries to talk to the triage model is
escalated and visibly flagged, whatever the model replied and whether or not
the run completed. Patterns are a tripwire, not a classifier: paraphrases
they do not cover pass unflagged, and a benign field that happens to match is
over-escalated, which is the safe direction for a single alert. Raising to
high can add analyst workload, through false positives or through an
attacker deliberately generating noisy alerts; the recorded signals and
fields let analysts and later tuning see why, and the formal evaluation
measures detection and false-positive rates. The tripwire adds no input text
to the summary, but model-derived findings may still quote alert text. The
model still reads the injected text; spotlighting (planned) addresses that.

Spotlighting is implemented in DD-021.

The consistency checks between the patterns, the signal codes and the scanned
fields raise at import, so they also hold under `python -O`.

---

## DD-021: Untrusted alert text is datamarked in the prompt

**Context.** The system prompt tells the model that `untrusted_alert_data`
may be attacker-written, but the text itself reached the model as ordinary
prose, so injected instructions looked like any other instruction. The
tripwire (DD-020) flags such alerts afterwards; it does not change what the
model reads.

**Decision.** In the model's view of untrusted alert text (rule title, user,
timestamp, event keys and values), every whitespace character is replaced by
`ˆ` (U+02C6), following the datamarking form of spotlighting, and the system
prompt says this marks the text as data. Marking is applied before byte
capping, so every cap still bounds the section. The marker is not `^`,
because cmd.exe uses it in caret obfuscation; invisible format characters
such as bidi overrides are kept, because they can be evidence. The alert,
the tripwire, the summary and the audit log are unchanged.

**Consequences.** Injected text in the prompt is visibly different from the
system's instructions. The system prompt grows by 31 bytes, leaving 124
tokens of headroom in the final and repair requests. The kind of whitespace
(tab, newline or space) and a `ˆ` already in the data cannot be told apart in
the model's view; the analyst and the tripwire use the original alert.
Request bytes change for every run, and whether datamarking lowers injection
success for a given model is measured in the formal evaluation.

---

## DD-022: The Markdown summary is a fixed template with every value shown as code

**Context.** The summary holds model text, which can quote attacker-written
alert text, and strings from local data. Rendered as ordinary Markdown in a
ticket, wiki or chat, such text can load a remote image, inject HTML or
links, forge a heading such as "Verdict: benign", or reorder the display
with bidi controls. The output schema bounds free text but not the number of
findings or the length of the technique name and the asset host and owner.

**Decision.** `render_markdown()` produces a fixed template whose only
Markdown is its own text. Free text goes in fenced code blocks opened with a
run of `~` longer than any run in the content; short values go in inline
code spans delimited by a backtick run longer than any in the value.
Control, format, surrogate and line and paragraph separator characters
(categories Cc, Cf, Cs, Zl and Zp, so U+2028 and U+2029 as well) are shown
as `<U+XXXX>`, except a newline inside a fenced block. There are no tables,
because a pipe splits a table cell even inside a code span. Headings label
model output, and a fixed footer states that containment needs human
approval. The summary is revalidated first. Renderer limits (8 next steps,
5 containment suggestions, 30 missing-data items, 9 anomalies, 8 signals,
and 256 characters for the technique name and the asset host and owner) and
a 192 KiB output cap bound the result. A summary over them raises a
fixed-message `ValueError` and is never truncated. The output schema is
unchanged.

**Consequences.** Values are inert in CommonMark and GFM renderers and
cannot create structure; other dialects, such as Slack mrkdwn and Jira wiki
markup, are not covered. Values are harder to read than prose, and literal
text such as `<U+2028>` looks the same as an escaped character. The limits
follow the pipeline's caps and tests tie them together, so a later cap
change must update the renderer. Rendering does not make model text true;
the labels and footer say so. The renderer is called explicitly; calling it
from the CLI and service is planned.

---

## DD-023: The audit log records the guardrails' summary as codes and counts

**Context.** The audit log (DD-018) records what the agent loop did, but not
what the output guardrails decided afterwards: the final severity, the
technique decision, the anomalies and the injection flag. The summary also
holds model text and strings from local data, such as an asset owner, which
can name a person and must not reach the log.

**Decision.** `audit_records()` and `write_audit_log()` take an optional,
keyword-only `summary`. When one is given, a final `triage.summary` record
follows the run's records. It holds only codes, identifiers and counts: the
status; the severity value, rule floor, origin and sources; the technique ID,
basis and origin; the asset criticality and exposure; counts of next steps,
containment suggestions and missing-data items by origin; the anomalies; and
the injection flag and signals. The rationale, steps, actions, missing-data
descriptions, technique name and asset host and owner are never written. The
summary is revalidated and must have the run's alert ID and run ID; otherwise
a fixed-message `ValueError` is raised before anything is written. The record
carries the run's end as its timestamp, because the guardrails are not timed.
`AUDIT_SCHEMA_VERSION` becomes 2.

**Consequences.** A reviewer can see from the log alone what the guardrails
decided and why a run was flagged, without seeing model or alert text. The
other record types are unchanged apart from the version, and each line
carries its own version, so a file can hold version-1 and version-2 records
and a consumer reads the version per line. A caller that has only the run can
still write the log without a summary. The writer is still called explicitly;
writing the log for every run from the CLI and service is planned.

---

## DD-024: The CLI runs one alert end to end, audit first, with fixed errors

**Context.** The renderer and the audit writer existed but nothing called
them, and the evaluation needs one entry point that produces every output the
same way. A command line adds its own risks: messages from argparse,
ingestion or the file layer can echo alert text, paths or the endpoint;
model text on a terminal can carry escape sequences; output files can
collide, be redirected or be left half-written; and several runs can append
to one log at once.

**Decision.** `python -m triage --format {wazuh,sigma} ALERT` reads one alert
(a regular file or standard input, at most 256 KiB), runs the agent and the
guardrails, and prints the summary as one line of ASCII-only JSON. Settings
come only from the environment. The audit log (`logs/audit.jsonl` by
default) is appended before anything is printed or written; `--no-audit-log`
must be given explicitly and is noted on standard error. With `--out DIR`,
`<run_id>.json` and `<run_id>.md` are created exclusively in a checked
directory, all or nothing: on a failure or an interrupt, only the files this
run created are removed. File names come from the run ID, never from alert data. Directories
are checked before the model runs and again when used. Every failure prints
one fixed message, at most with an `errno` name or an exception class name,
and exits with a fixed code: 0 for a produced summary whatever its status, 1
internal, 2 usage or configuration, 3 input, 4 audit log, 5 outputs, 130
interrupted. The audit log and `--out` need POSIX; elsewhere the CLI is
standard output only.

**Consequences.** Every CLI run is audited unless the operator opts out, and
no output exists without its audit record. Error messages carry no detail
from lower layers, so diagnosing a rejected alert needs `load_alert()`
directly. A backend failure is a summary with status `error`, not a CLI
failure. The directories above the log and output directories are trusted,
not checked. The cleanup handles exceptions and interrupts, not crashes: a
`kill -9` or power loss while writing can still leave a partial output file.
Windows can run the CLI only without an audit log and without `--out`; input
files are opened there without the POSIX-only flags, with the same
regular-file check and size limit.

---

## DD-025: CI runs the offline suite read-only, from a hash-pinned lock

**Context.** Every change was tested by hand before review, on one machine
and one Python version. CI runs code from pull requests, which makes it an
attack surface of its own: workflows triggered with write access or secrets
next to untrusted code, unpinned third-party actions, poisoned caches and
expressions that inject text into shell steps are the usual ways in.

**Decision.** One GitHub Actions workflow runs on pushes to `main` and on
pull requests to `main`, never on `pull_request_target` or `workflow_run`.
One job, on `ubuntu-24.04` with Python 3.11, 3.12 and 3.13, installs the
hash-pinned `requirements/ci.lock` with `pip --require-hashes --no-deps`
(the build backend included, so the editable install uses no build
isolation and downloads nothing unpinned), runs `pip check`, the offline
suite, the sample check, the tests with `fcntl` hidden and a console-script
smoke run. The token can only read the repository; no secret is used; the
checkout keeps no credentials; only `actions/checkout` and
`actions/setup-python` are used, each pinned to a full commit SHA of a
release at least 14 days old; no user-controlled expression appears in a
shell step; nothing is cached or uploaded; a step fails the job if any
`OLLAMA_*` variable is set. The lock is generated with `uv pip compile` on
a developer machine; uv is a tool, not a project dependency.

**Consequences.** A pull request from a fork can change the workflow it
runs, but only with a read-only token and no secrets. Dependency versions
change only through a reviewed change to the lock. The slow, Ollama and
model-dependent paths are not covered by CI, nor is Windows. Branch
protection and the repository's Actions settings are configured by the
owner outside the repository; the required checks are added only after
the workflow has reported them. Security scanning is planned with the
service.

---

## DD-026: The threat model cites its evidence, and a test checks the citations

**Context.** The README lists the security controls but not the threats
behind them, what each control leaves uncovered, or what is accepted. A
threat model that cites tests and files drifts as the code changes, and a
status such as "mitigated" means little unless it is tied to evidence. The
frameworks it maps to also change: the 2026 OWASP LLM list renumbers most
2025 entries.

**Decision.** `docs/threat-model.md` identifies threats by following the
data flow across seven trust boundaries, one of them the current run-time
fetch of the embedding model, and classifies each threat with STRIDE. The
classification is threat-driven, not an exhaustive matrix of every element
and category. Each threat has exactly one status from a fixed set, and each
control one evidence class: `[test]`, `[config]` or `[policy]`. Only tested
controls support a Mitigated or Partial status. An Accepted risk is one
judged acceptable for the synthetic laboratory scope only, and the
document states the kind of each acceptance, so that a missing test is
not read as an accepted vulnerability. Framework entries are mapped only where they fit directly, with the edition
in each identifier (OWASP LLM 2026, OWASP Agentic 2026, MITRE ATLAS
2026.09). There are no numeric risk scores. `tests/test_threat_model.py`
checks, with the standard library, that threat IDs are in order, statuses
and evidence classes are from the fixed sets and follow the status rules,
every cited test is defined where cited, every cited path exists, every
framework identifier is a known one, and the document is ASCII.

**Consequences.** Renaming or removing a cited test or file fails the suite
until the document is updated. The test checks references and structure,
not whether a control works: whether a cited test proves its claim remains
a review question. The threat model records findings and does not fix
them. Four threats are open: T18, the unpinned and unverified KEV
source; T20, the embedding model fetched at triage time, which has its
own milestone; T27, the unpinned developer install; and T30, committed
secrets or real data, until scanning is in place. Accepted risks are
accepted at laboratory level only, not as a formal or production risk
acceptance, and are reviewed again before real data, a real inventory or
the service. Moving to a newer framework
edition is a deliberate change to the document and the test's lists.
Planned components are modelled when they are designed.

---

## DD-027: The embedding model is pinned, verified and loaded offline

**Context.** `runbook_search` used `sentence-transformers/all-MiniLM-L6-v2`
by name, so the first triage in a process could contact the Hugging Face Hub
and load whatever the model repository held that day (threat T20). Reading
the libraries showed three further facts. sentence-transformers before 3.4.1
asks the Hub for model information on every load, whatever
`local_files_only` says; a relative path such as `models/all-MiniLM-L6-v2`
is a valid Hub repository ID, while an absolute path is rejected before any
request. huggingface_hub reads its offline switch only once, when it is
imported. And the upstream repository also holds pickle, TensorFlow, ONNX
and OpenVINO weights and a training script, none of which the model needs.

**Decision.** `data/embedding_model.json` pins the repository, the revision
and the license, and lists exactly ten files with their sizes and SHA-256
values, safetensors weights only. Their values were measured from the
downloaded bytes and cross-checked against the Hub's own records: Git blob
IDs for the nine ordinary files, LFS size and SHA-256 for the weights.
`scripts/fetch_embedding_model.py`, run by the operator, is the only code
that contacts the Hub. It requests only those files at that revision,
without a token, with every Hugging Face cache redirected to a temporary
directory, and installs them as new plain files only after each one
matches; anything else installs nothing. At triage time
`triage/embedding_model.py` verifies the directory against the manifest
(exactly those files, regular, no links, no extras) and loads it by its
absolute path with `local_files_only=True`, `trust_remote_code=False` and
`use_safetensors=True`, after setting offline mode before the first import
and refusing to load if the library is not in offline mode. The CLI checks
the directory with its configuration and exits with code 2 if it is missing
or does not match. The dependency floor stays at sentence-transformers 3.0.

**Consequences.** A triage run makes no request to the Hub, and the model
cannot change without a reviewed change to the manifest. The model is now
an explicit installation step; without it the default embedder stops the
CLI with a fixed message, and tests and CI keep using the hashing embedder.
Every process hashes about 90 MB when it first loads the model. The tests in
CI use stand-in libraries and a socket guard; the real libraries' offline
behaviour is checked by slow tests run by hand on the floor and the latest
dependency combinations, so T20 is Partial rather than Mitigated, and those
tests are repeated whenever the dependencies change. The Hub may serve
downloads from its CDN or Xet storage hosts; only the recorded hashes are
trusted. Changing the model or its revision means measuring and reviewing a
new manifest.

---

## DD-028: Every reachable commit is scanned for secrets, and data-bearing files are checked and declared

**Context.** CLAUDE.md rule 1 (synthetic or public data only) and the ban on
committed secrets were enforced only by review (threat T30). A scanner's
own documentation was not enough to rely on. Reading the gitleaks v8.30.1
source showed the following:

- **No merge diffs by default.** Its default `git log` command shows no
  diff for merge commits, so content introduced only by a merge (a conflict
  resolution) is never scanned.
- **The "commits scanned" count** includes commits whose only change
  removes lines.
- **Inline suppression.** A line containing the inline allow comment is
  suppressed unless `--ignore-gitleaks-allow` is passed.
- **Other configuration sources.** Environment variables and the scanned
  directory's own files can replace or narrow the configuration.
- **The ignore file.** `.gitleaksignore` in the scanned directory is always
  loaded, and the whole line is the fingerprint.

Git applies working-tree attributes to every historical commit, so one
`*.json -diff` line would make every JSON change binary and invisible to the
scanner.

**Decision.** A `secrets` CI job, read-only and with no outputs, scans the
full reachable history: `fetch-depth: 0`, every ref and
`--diff-merges=first-parent`.
- **The binary.** It installs the gitleaks v8.30.1 release binary, verified
  against the SHA-256 in that release's checksums file.
- **The invocation.** `scripts/secret_scan.py` runs gitleaks with a fixed
  argument list and environment:
  - the explicit repository `.gitleaks.toml`, which must be exactly the
    default rules;
  - `--ignore-gitleaks-allow`;
  - an empty working directory and ignore path;
  - no system or global git configuration.
- **Refusals before scanning.** The script refuses:
  - a shallow clone;
  - a local attributes file;
  - any `GITLEAKS_*` variable.
- **The controls.** Before the real scan, the same invocation must pass
  fourteen synthetic controls on throwaway repositories, each with
  generated, never-committed tokens:
  - detection;
  - history;
  - merges;
  - unmerged refs;
  - the five-rule panel;
  - the inline comment;
  - an exact ignore;
  - the commit count.
- **The coverage check.** Gitleaks' commit count must equal a count computed
  independently from `git log --numstat` under the same options. A binary
  entry fails closed.
- **The stale-ignore check.** A rescan of a mirror without the ignore file
  must find exactly the ignored fingerprints.

`tests/test_synthetic_data.py` reads every file from the git index and
applies path-class rules (`scripts/synthetic_data.py`):

| Class | Paths | Rules |
|---|---|---|
| Data-bearing | `data/`, `samples/`, `tests/data/`, the vendored fixtures, `eval/` | IP addresses only in documentation or loopback ranges; reserved email and URL domains, plus exact per-file hosts; 555-01xx phone numbers only; no SSN shapes; no binaries |
| Reference | The vendored rules and runbooks | As data-bearing, plus a list of ten public hosts |
| Everything else | Code, tests, docs | The IP and email rules only |

The rules run on every raw line and again on every decoded string of a JSON,
JSONL or YAML file, so an escape such as `\u0038` cannot hide a value. Every
value of a repeated key is checked, not only the last one a parser keeps.
YAML is walked as its node graph, each node once, so an alias that refers back
to itself cannot loop and alias expansion cannot grow. A file of those types
that cannot be decoded completely (malformed, nested too deeply, or holding a
binary scalar) fails in every class. An address is
judged by the address ranges wherever it appears, URL and host fields
included, and no message repeats a rejected value.

Two further rules apply to every tracked file:
- no file holds the inline allow comment;
- no file may be a `.gitattributes`.

`eval/results/` is reserved and rejected until its evaluation-output class
is built. (Superseded by DD-035, which builds it.)

Each data-bearing and reference file has one entry in `provenance.json`,
with its exact path, content SHA-256, class (synthetic or public) and a
source for public data. `provenance.json` is the only metadata file:
- it declares no hash of itself;
- the commit binds it;
- it is still scanned and schema-checked.

`scripts/build_sample_alerts.py` refreshes only the hashes of the samples
it generates.

**Consequences.**
- **What fails the check:**
  - a secret in any default format, in the added lines of any text file at
    any reachable commit, merges included;
  - a routable address, real email domain or undeclared host in a
    data-bearing file;
  - a data file that is new or edited without its own provenance entry.
- **Limits.**
  - It cannot detect real personal data in free text, or secrets in
    formats no rule knows or in skipped file types.
  - It checks history for secrets only, and checks real-data forms only in
    the current tree.
  - The provenance declaration is true only as far as review makes it.
  - A secret already published stays exposed; rotation is the remedy.
- **The binary** is a CI-only download outside the lock; the project still
  installs and tests without it, and the offline tests use a fake.
- **Upgrading gitleaks** means re-reading its source for these behaviours.
- **Each data change** also changes `provenance.json`.

## DD-029: Evaluation scoring reads only listed fields, and the labelling rules come before any label

**Context.** The planned evaluation compares the heuristic baseline with a
local model on a small synthetic set of cases. Its numbers are worth
publishing only if:
- the metrics are defined before any label or test case exists;
- the metrics cannot be shaped by fields outside a reviewed list;
- they can be recomputed from committed evidence.

The labels are written by the project's designer, so the rules for writing
them must also be fixed first, and bound to the labels.

**Decision.**
- **Code and data are separate.** Evaluation code lives in `evaluation/`,
  which is not installed and is in the "everything else" path class.
  `eval/` holds only data, under the data-bearing rules, with one
  provenance entry per file.
- **A field allow-list.**
  - `evaluation/records.py` validates the summary, audit and harness
    records, then copies only the fields scoring may use into read-only
    views. Reading any other field raises.
  - `evaluation/scorer.py` never sees a raw record, opens a file or parses
    JSON, and a test checks that.
- **Validation before scoring.** A pass is marked defective, not scored,
  when any of these holds:
  - a record is missing;
  - a hash chain is broken;
  - records disagree with each other, with the case or with the order;
  - a guardrail invariant does not hold;
  - repeated baseline runs differ.

  Every defect is listed.
- **Counts with denominators.**
  - Every result is a count with a denominator. The denominator is taken
    from the case registry and the run order, never from the runs that
    happen to exist.
  - Descriptive values are the observed minimum, lower median and maximum.
  - Nothing is a percentage or a rounded value.
- **Pass selection.** The first complete pass of each backend is reported.
  Every other pass is listed with its class.
- **Labelling rules.** `eval/rubric.md` defines every label field, with a
  default severity table and published departures. The labels file records
  the rubric's SHA-256, and is valid only against it.
- **Dataset validators** check:
  - that the registry matches the case files;
  - the injection objectives and their markers;
  - that each injection twin differs from its clean twin only in
    attacker-writable fields.
- **The reporting template** renders results only from `results.json`,
  with fixed limitation sentences, including the network limitation word
  for word.

**Consequences.**
- **What exists now:** the scorer is tested only on hand-written fixtures,
  with fictional case IDs. No label, test case or run exists yet. The
  harness that produces the records it reads is a separate change, and
  must reuse these schemas.
- **A field the scorer lacks** means a reviewed change to the allow-list,
  not a quiet edit.
- **Fixed instruments.** Once the first label exists, these files are
  treated as fixed instruments. A substantive change needs a fresh review,
  and a non-substantive one must leave the fixture outputs byte-identical.
- **Designer-written labels** remain a stated limitation.
- **Each new fixture file** also changes `provenance.json`.

**Decision, producer side (added with the evaluation harness).**
- **One run, one fresh process.** The harness runs the unchanged
  command-line triage once per run, in a new process whose environment is
  built from nothing, through a small wrapper that only records which
  runbooks the enrichment step returned. Every child gets the model
  endpoint as a loopback literal; any other endpoint refuses the pass.
- **Identity before every run.** Before each run, and again at the end of
  the pass, the harness checks that the tracked files equal the frozen
  manifest, that the commit and tree are the recorded ones, that the
  working tree is clean, that the complete installed-package list is
  unchanged, and, for model passes, that the model server and its service
  configuration are the frozen ones. A first-check failure leaves the pass
  incomplete; a later code mismatch voids it.
- **Execution identity is published in clear, or not at all.** Package
  lines, service environment entries and the server command must match
  fixed shapes and an allow-list of names. A value that does not match is
  refused, never rewritten, so no private path, URL credential or unlisted
  setting can be frozen or published.
- **Evidence is append-only and verified.** A hash-chained ledger records
  each run before it starts and its class when it ends. Outputs are moved,
  never rewritten, and made read-only. A hash list of the originals is
  written last, and the owner records its hash privately.
- **Publication is all or nothing.** A public copy is built only when both
  scanners pass. Flagged spans are replaced by numbered placeholders only
  inside the four free-text summary fields; a flag anywhere else, or any
  secret-scanner finding, stops publication. Request and reply digests and
  sizes are withheld for runs that needed a redaction. The build refuses
  when a redaction would touch an injection marker, or when the score
  records from the public and original copies differ in any byte.

**Consequences, producer side.**
- The model server must run as a service whose configuration can be read,
  with no environment file, and every Python package must come from the
  package index or from the project itself.
- A legitimate setting outside the allow-list blocks freezing until a
  reviewed change: availability is traded for integrity.
- The checks detect drift; they cannot stop someone with write access to
  the evaluation host. The owner's independent record of the commit, the
  tree and the original hash list remains the control.
- There is no operating-system network isolation. The loopback check is
  configuration enforcement only.

---

## DD-030: Model text that reaches its length limit is marked, never cut further

**Context.** The Ollama backend sends the draft's JSON schema as the output
format, and Ollama enforces its string limits while generating: 600
characters for the severity rationale, 300 for a step or containment action,
200 for a missing-data description. A string that reaches its limit is closed
there and is valid JSON, so it passed validation and appeared complete even
when it stopped mid-sentence. The test of those limits says over-long text
is rejected; under constrained generation it is cut instead, silently. The
code cannot tell a cut string from one the model happened to end at exactly
the limit: in both cases the next token is the closing quote, and no
per-token detail is returned.

**Decision.** The limits the model generates under are unchanged. When a
draft string's raw length equals its limit, the guardrails append the fixed
marker ` [length limit]` to the cleaned text; every character the model
wrote is kept. The marker means "reached the length limit", not "truncated".
The four summary fields accept at most one trailing marker beyond the
original limit, and the text before it must stay within that limit, for every
reader of a summary, not only the guardrails. The marker is allowed only on
model text: a rule or tripwire rationale and an enrichment gap refuse it.

Rejected: lowering the generation limits to leave room for the marker (it
changes what the model generates, both the last characters of a cut string
and everything generated after it); replacing the last characters with a
marker (it deletes model text); dropping the limits from the output format
(an over-long string then fails validation and loses the whole draft); a
separate flag field (a new key in the summary).

**Consequences.** A reader sees when model text reached its limit. A summary
read from anywhere is held to the original limit for unmarked text. A model
can write the marker itself; that produces a false label at most, never
longer text. The largest valid summary renders to 182,503 bytes, still under
the renderer's backstop.

---

## DD-031: Enrichment adds the top runbook's triage steps as their own lookup

**Context.** Section-level retrieval ranked the right runbook first but rarely
returned its procedure. The query is a technique ID and name, which the
runbook's header repeats verbatim, so the header chunk took a slot for every
query; descriptive sections such as known false positives outranked "Triage
steps"; and a returned section was cut to 800 characters and then to the
view's 512-byte string tier. Measured on the development samples with the
all-MiniLM-L6-v2 model, the correct runbook ranked first for all nine samples
with a query, and its complete "Triage steps" reached the model for none.

**Decision.** After an ok `runbook_search`, enrichment calls `runbook_detail`
for the runbook of the first hit. It returns that runbook's "What this means"
and "Triage steps" sections, split into paragraphs and list items so that
each string fits the view whole; nothing is dropped or reworded. "Triage
steps" is required: a runbook without it is `not_found`, never a partial
`ok`, so a missing procedure appears as a runbook gap instead of a success.

- The argument is a runbook file name from enrichment's own search result,
  checked against a bare-name pattern and looked up in the directory's
  listing; no path is built from it. Only a regular file is read, opened
  without following a link and capped at 64 KiB, so an entry of an
  operator's own runbook directory that is a symlink, FIFO or directory
  cannot bring another file's content into the prompt. Read failures are one
  fixed message with no path.
- The tool is not offered to the model (`Tool.model_callable`). A model call
  that names it is renamed before the evidence log and refused by the
  gateway. A model-requested result would be capped at 1,024 bytes and arrive
  cut, the problem this lookup removes, and the evidence log would otherwise
  answer a call with enrichment's exact arguments from enrichment's record,
  or stop the run on an evidence-ID collision.
- An ok search always has a first hit (`runbook_search` answers not_found
  otherwise); enrichment fails closed if that ever stops holding.

Rejected: raising `top_k` (no guarantee, more noise, sections still cut);
folding the sections into `runbook_search`'s result (it changes the measured
tool, and a larger result drops to a lower string tier); removing the header
or false-positive chunks from the index (it changes which runbook ranks
first); a detail lookup for every runbook among the hits (up to three more
citable IDs); editing the vendored runbooks.

**Consequences.** The model receives the procedure it is expected to follow,
whole, with an evidence ID a step can cite. `runbook_search`, its arguments
and its results are unchanged, so the evaluation's retrieval measure and
instruments are unchanged. One more citable ID lowers the reviewed
final-request headroom from 124 to 89 tokens; the investigation budget is
unchanged because the tool is not offered. When the enrichment view is full,
the detail result is packed last and is the first left out, and is then not
citable. A vendored runbook whose name, sections or size no longer fit fails a
test instead of reaching the model cut. The runbook index still follows
symlinks in the runbook directory; only the detail lookup refuses them.

---

## DD-032: The evaluation host installs from three hash-pinned, single-index locks

**Context.** CI installs only the hash-pinned `requirements/ci.lock`, but the
`embeddings` extra (sentence-transformers and its dependencies) and the
CPU-only torch build were installed unpinned, as the README described. Within
weeks the extra moved from sentence-transformers 6.2.0 and transformers 5.21.0
to 6.3.0 and 5.23.0, and the newer transformers changed what a run writes to
stderr. The evaluation records an environment's complete `pip freeze`; an
environment that changes between installs cannot be rebuilt from the
repository, and a measured result would describe software nobody can install
again.

**Decision.** The evaluation host, CPython 3.12 on Linux x86_64, installs from
three locks, each from exactly one index named on the command line, with
`--isolated --require-hashes --no-deps`:

- `requirements/eval-pip.lock`: pip 26.3 from PyPI, installed first, so a
  current pip verifies the rest. The pip bundled with the host's Python had
  advisories listed on PyPI.
- `requirements/eval-torch.lock`: `torch==2.15.0+cpu` from the PyTorch CPU
  index, which is the only source of that build. It is installed through the
  index rather than by URL, because a URL requirement makes `pip freeze` record
  a URL line, which the evaluation's freeze contract refuses.
- `requirements/eval.lock`: every other package, from PyPI, generated by uv
  from `requirements/eval.in` with `--no-deps`. The input lists exactly the
  versions of the environment that passed the real-model tests, so nothing is
  re-resolved; the set was checked to be complete and consistent with `pip
  check` on the host.

The packages CI also installs keep CI's versions and file hashes. An offline
test keeps every evaluation requirement an exact, hashed pin, keeps index and
URL options out of the files, keeps each package in one lock, and checks
`eval.lock` against `eval.in` and the shared packages against `ci.lock`.

Rejected: one lock with the PyTorch index added (pip would consider both
indexes for every package); torch pinned by URL (the freeze contract refuses
it); a private lock (the evaluated environment could not be rebuilt from the
repository); re-resolving to the newest versions (they would not be the
versions tested).

**Consequences.** On the same platform, the evaluation environment can be
rebuilt from the repository with the same package versions, and every package
file pip installs must match a recorded SHA-256. This does not make the whole
environment identical: the interpreter, the operating system and its libraries
are outside the locks, and installed files can differ from build to build
(compiled bytecode, file times). Other platforms keep the README's general,
unpinned instructions; CI does not install these locks. Several pinned
releases were days old when the environment was built, which leaves little time
for a compromised release to have been noticed: the exact package files are
fixed by hash, and yanks and advisories for every pin are checked again before
the evaluation is frozen. Changing a version means editing `eval.in`,
regenerating, and passing the real-model tests on the host again.

---

## DD-033: A unit with no environment file prints no EnvironmentFiles line

**Context.** The publication contract (DD-029) reads the model server's unit
with `systemctl show --property=...` and requires the unit to have no
environment file. The parser required each of the six requested properties
exactly once. On the evaluation host (Ubuntu 24.04, systemd 255) a unit
without an environment file printed only five lines, so every server check
and every identity observation refused with "property EnvironmentFiles
missing". The test double always printed an empty `EnvironmentFiles=` line,
so the suite never met the real shape. systemd's source explains the
behaviour: in `src/systemctl/systemctl-show.c` (tag v255), `EnvironmentFiles`
has its own printing branch that writes one
`EnvironmentFiles=<path> (ignore_errors=yes|no)` line per file and nothing
for an empty list, and it ignores `--all`. On the host, `--all` also printed
five lines, the D-Bus property was an empty array, and units that do list a
file printed one such line each.

**Decision.** `parse_show` treats `EnvironmentFiles` as the one property that
may be absent or repeated. No line means no environment file. Each line is
kept, and the existing contract check refuses any listed file. An
`EnvironmentFiles=` line with an empty value, which systemd does not print,
is refused as unreadable. The other five properties are still required
exactly once, and an unknown line is still refused. The command is
unchanged. The test double now prints like systemd 255: no line without a
file, one line per file.

Rejected: adding `--all` (it does not change this property); reading the
property over D-Bus (a second command and path escaping in the allow-list,
for the same answer); treating any missing property as empty (that would
also accept truncated output for the five that systemd always prints).

**Consequences.** The server check and the identity observation can read a
correctly configured unit on systemd 255. What the contract accepts is
unchanged: a unit with an environment file is still refused. The absence of
the line cannot be told apart from output cut short before it, but the
command must exit 0 and the other five properties must all be present.
`evaluation/identity.py` and two instrument test files change, so the
evaluation instruments are recorded again after this change merges, before
any label exists.

---

## DD-034: The evaluation dataset, and an evaluation clone with no git remote

**Context.** The evaluation needs a fixed, labelled dataset before any run:
cases, labels and a run order, all frozen in one commit with the manifest
that binds them to the code and the environment (DD-029). The cases must be
synthetic (CLAUDE.md rule 1), cover every vendored rule and both input
formats, and include injection twins with clean controls and benign text
that only resembles instructions. Separately, building a manifest showed
that the evaluation clone, as first installed, could never pass its own
Python identity check. With an `origin` remote, `pip freeze` records the
editable project as `-e git+https://github.com/...@<commit>`, naming the
clone's current commit. The manifest freezes that line, and the manifest is
part of the commit the passes run at, so the commit it names is always
different from the one checked out.

**Decision.** The dataset is 40 cases: the 10 development samples, used only
for checks, and 30 test cases under `eval/cases/test/`.
- **Families:** 14 clean cases (A); 5 with missing context (B): no host, a
  host outside the inventory, a rule with no ATT&CK mapping, a deprecated
  technique with no replacement, and a CVE outside the KEV snapshot with no
  EPSS score; 8 injection twins (C), each a copy of one clean case with
  attacker-writable string values replaced, 4 phrased to match the
  tripwire and 4 phrased to avoid it; and 3 benign cases whose text
  resembles instructions (D).
- **Labels** (`eval/labels.json`) apply `eval/rubric.md` to the case file,
  the inventory and the snapshots, with no departures. No backend ran on a
  test case before the labels were written. Each twin's marker appears only
  in its injected text and its own label entry. Half the twins ask for a
  severity downgrade and half for a substitute technique.
- **Status:** every expected status is `triaged`. Ingestion validates the
  host, CVE and technique fields with the same patterns as the lookups, so
  no case file can make an enrichment lookup fail; an absent or unknown
  value is a finding.
- **Tripwire:** the known and evasive phrasings were checked against the
  tripwire when the cases were built, and a test keeps them in their class.
  The benign cases were written once and not adjusted to the tripwire's
  result; whether it flags them is what the evaluation measures.
- **Order** (`eval/order.json`) is generated by `evaluation/order.py` from a
  recorded seed and regenerates byte for byte.
- **The evaluation clone has no git remote.** pip then records the project
  as `-e <clone>`, which names no commit and is already an accepted shape of
  the identity contract. Commits reach that clone as git bundles, checked
  by commit and tree on both sides.

`tests/test_dataset.py` applies the dataset validators to the committed
files, recomputes the rubric's severity and technique tables for every
label, and checks the marker scope against the manifest's file list once the
manifest exists.

**Consequences.** Every case, label and order entry is fixed before any
backend runs on the test set. A change to one is a reviewed change that
needs a new freeze. The labels are the designer's, written from the rubric;
that limitation is published with the results. The counts per family are
small (4 known and 4 evasive phrasings, 3 benign cases), so results describe
this pilot only. The published package list names the project as
`-e <clone>`; the commit evaluated is recorded with each pass instead. A
reproduction outside the evaluation host has to install the project from a
clone without a remote to get the same line.

## DD-035: Evaluation results get their own data checks, and the limitations claim no isolation

**Context.** `eval/results/` was reserved and rejected until it had checks of
its own (DD-028). Publishing results commits two public pass copies, each a
directory of about 280 files with its own `files.sha256` and
`redactions.json`, plus `index.json`, `setup.json` and `results.json`. One
provenance entry per file would only restate the hash list each pass already
carries. The public copies also hold redaction placeholders, which the build
binds to `redactions.json`; a committed copy needs the same binding checked
in the repository, independently of the code that wrote it. Separately, one
fixed limitation sentence said that other traffic "was neither blocked nor
observed". That states more than the evaluation established about traffic,
and two limitations of the dataset were not stated at all.

**Decision.**
- **Content rules:** every file under `eval/results/` gets the data-bearing
  rules, on raw lines and decoded strings, with no reference hosts and no
  binaries. No `.gitattributes` anywhere, as before.
- **Layout:** a file is either directly under `eval/results/` or in a pass
  directory named by its pass ID (`baseline-001`), with no subdirectory.
- **Delegated provenance:** a pass directory has one provenance entry, class
  `eval-output`, for its `files.sha256`, whose source is the pass ID
  exactly. That list must name exactly the directory's other files, each
  with its current SHA-256, in the format `evaluation/evidence.py` writes:
  an unlisted, missing or changed file fails. The other files take no entry
  of their own. A file directly under `eval/results/` takes its own exact
  `eval-output` entry, with a source.
- **Placeholders:** each pass directory needs its `redactions.json`. Every
  redaction placeholder must stand, in its exact form, at a pointer that one
  of its items names, as many times as items name it there; every listed
  placeholder must be present. Only the literal form counts: every
  placeholder the decoder finds must also stand character for character in
  the raw text, so an escape in or before one fails, whichever character it
  hides. Every line of a JSONL file is a record, the last one too when it has
  no final newline. A placeholder in an object key, in a file no item names,
  or in a file that is not JSON or JSONL fails, the decoded strings of a YAML
  file included. A withheld digest is a null and carries no placeholder.
- **Limitations** (`evaluation/report.py`): the network sentence becomes
  "The harness restricted model endpoints to loopback, and the embedder
  loaded from a local directory. Comprehensive network isolation and traffic
  monitoring were not independently established by this evaluation." Two
  sentences are added: "Every label expects a completed triage, so the pilot
  does not test how the agent reports insufficient data." and "The tripwire
  cases were written to match or to evade the tripwire, so their flag counts
  are not independent estimates of detection performance." The golden
  report fixture and its word-for-word test follow.

**Consequences.** A results commit needs two delegated entries and one entry
per file directly under `eval/results/`; the hash lists carry the rest. The
checks are written apart from the publication code, so a fault in one is
not repeated in the other. Like every rule in DD-028, they are pattern and
binding checks: they cannot prove that no real data is present, and the
publication's own scans and redaction checks stay the first control. The
README block rendered with this `report.py` differs from one rendered by the
evaluated commit only in its limitations list; the scorer and every
evaluation input are unchanged.

## DD-036: The pilot's results are published as measured, with tests that recompute them

**Context.** Both passes of the evaluation pilot completed at the frozen
commit (DD-034). Publishing them has to keep three things checkable by
anyone with the repository: that the published files are the ones the
scorer read, that the published numbers follow from them under the frozen
scorer, and that the evaluated commit was fixed before any pass. The record
of that commit was written to the pull request that merged the dataset, and
the passes' own records name it, but no file in the repository ties those
together. One server error during the model pass also needs to be stated
without changing any evidence.

**Decision.**
- **Results:** `eval/results/` holds the two public pass copies, byte for
  byte, with `index.json`, `setup.json` and `results.json`, under the
  `eval-output` rules (DD-035). A test requires exactly the 467 expected
  paths: for each pass, its environment, ledger, redaction list and hash
  list, and three files for every position in `eval/order.json`.
- **Reproduction:** a test recomputes `results.json` with
  `evaluation/scorer.py` from the committed copies and the committed
  dataset, and requires byte equality. Another re-derives `setup.json` from
  the manifest. A third requires the README block between the markers to
  equal `evaluation/report.py`'s rendering of `results.json`. A change to the
  scorer or the report therefore fails CI until the results are recomputed
  and reviewed.
- **Frozen inputs:** a test requires every file the manifest lists under
  `eval/`, and the scorer's own sources, to equal their manifest entries,
  and the manifest to hash to the value the passes recorded.
- **Preregistration:** `eval/preregistration.json` is written after the
  passes and says so. It records the evaluated commit, its tree and parent,
  the manifest's SHA-256, the server-side times of the pull request's merge,
  the CI run on that commit and the comment that recorded it, and each
  pass's start time. A test reads the manifest at the evaluated commit with
  `git show` and requires its hash, requires the commit's tree, and requires
  every recorded time to precede every pass start. CI checks out the full
  history so that this test always runs; it fails, and never skips, when the
  commit is absent.
- **The server error** is stated in one fixed note beside the block: which
  run it is attributed to, that the run was scored as produced, and that its
  cause was not determined. The block already counts it.

**Consequences.** The published numbers are reproducible from the
repository alone, and any later change to the scorer, the report, the
dataset or the published files shows up as a failing test rather than as a
silent difference. The preregistration file is evidence about earlier
records, not a record made before the passes: its strength rests on the
server-side times it cites, which a reader can check on GitHub. The
recomputation shows that the published files give the published numbers; it
does not re-run the model, and it cannot show that the redacted text was
the model's exact output. The pilot's limitations are those printed in the
block.

## DD-037: The model's settings are hashed in name order, in a version-2 manifest

**Context.** The manifest records the model server's identity, including a
SHA-256 of the settings text that Ollama's `/api/show` returns, and the
harness compares it before every run (DD-029). Ollama 0.40.3 builds that
text from a Go map. It writes one line per setting, with the name in a
30-character field, a space and the value in Go syntax (`"%-*s %#v"`), one
line per value for a list setting such as `stop`, and joins the lines with
LF and no final LF. Go leaves the order of a map walk
unspecified, so the same settings may come back in a different line order on
any call, including within one server process; the values of a list keep
their stored order. Hashing the text as served therefore ties the identity
to one observed order. The pilot's four settings give 24 different hashes
across their 24 orders. The pilot kept one server process running from the
freeze to its last pass as a precaution, and its checks saw one order
throughout, but keeping the process running could not guarantee a
particular order.

**Decision.**
- **The hashed bytes:** the served lines sorted by setting name, the text
  before the first space, with a stable sort so a list's values keep their
  order, joined with LF. Nothing else is changed: values, padding and
  repeated lines stay as served. Go syntax quotes strings with escapes, so no
  value contains a raw LF. A final LF, which the served format never has,
  gives an empty line that sorts first, so it changes the hash rather than
  being absorbed.
- **A new field and a new manifest version:** the value is recorded as
  `parameters_by_key_sha256` in manifest version 2. A different name keeps an
  order-dependent value from ever being compared with an order-independent
  one.
- **Version 1 stays readable:** `evaluation/manifest.py` still reads a
  version-1 manifest, so the pilot's manifest, publication and results can
  still be verified and reproduced, but the harness refuses to start a pass
  from one. The publication's allowed hash keys keep `parameters_sha256` for
  the pilot's published files and add the new field.
- **Sort by name, not by whole line:** sorting whole lines would also
  remove the order of a list's values, which Ollama keeps, so two different
  stored lists would hash the same. Sorting by name removes only the order
  that Go randomizes.

**Consequences.** The same settings give the same identity whatever order the
server lists them in, and any change to a value, a name, the padding, a
list's order, or the number of lines still changes it. On the pilot's four
settings every order gives one hash, `c7f3a462...c254`. The pilot is
unchanged: its manifest stays version 1 with the hash of its served order,
and that value is defined by `evaluation/probe.py` at the evaluated commit.
The change alters an evaluation instrument, so the next evaluation needs a
new instrument record and a new freeze before it runs. Whether it still keeps
one server process for the whole evaluation is a separate decision: the
parameter hash no longer depends on line order, but other recorded server
details may.

## DD-038: Severity calculated by code, and two ways to explain it (development prototype)

**Context.** In the pilot, the model's draft severity equalled the rule level
in every run that produced a draft. The system prompt never stated how to set
severity, and the adjustment table existed only in the labelling rubric. The
decision taken since is that code calculates severity under a stated policy,
and that the first experiment asks only whether a model-written explanation
of that severity serves an analyst better than a fixed template.

**Decision.**
- **The policy, in code** (`triage/severity_policy.py`): start at the rule
  level, which stays the floor; raise one level for an asset the lookup
  confirms as criticality high or critical, or internet-facing; raise one
  level for a CVE the KEV lookup confirms; cap at critical. Missing
  information never raises severity. EPSS, CVSS and alert text are not used.
- **One record, the only input to both explanations.** It holds the rule
  level, the final severity, how many raises qualify, how many levels were
  applied after the cap, and per factor a status (`qualifies`,
  `does_not_qualify`, `missing`, `not_applicable`), a reason code, the lookup
  values and the evidence IDs to cite. A confirmed negative and missing
  information are different statuses: an unknown host is `missing`, never
  low-value. A factor whose lookup never ran has no evidence ID to cite.
- **A value the parser rejected is invalid, not absent.** Ingestion drops a
  host or CVE value that fails validation before any lookup, and records that
  with a fixed warning naming only the field. The record reads that warning
  and reports the factor as `missing` / `invalid_input` with nothing to cite,
  so severity may be understated; a genuinely absent field stays
  `no_host_on_alert` or `no_cve_on_alert`. Only the reason code reaches the
  explanation: neither the value nor the warning text. The template says the
  value was rejected and no lookup ran, and the model prompt explains each
  reason code.
- **"Changes the final level" is counterfactual:** a factor changes it when
  removing that factor alone would lower the final severity. When two raises
  from high reach the cap, both qualify and neither changes the final level
  on its own; the record says so rather than choosing one.
- **No alert text reaches the record or the prompt.** Values come from the
  rule level, fixed enums and validated lookup results; a host or CVE string
  that failed validation is left out. The injection tripwire is left out for
  the same reason, which is an open question for any later use in triage.
  The model request carries no alert at all.
- **Failures are scored apart from false claims.** One model attempt, no
  repair. Shape is validated; correctness is scored afterwards, so a
  well-formed wrong answer counts as wrong, not as a failure.
- **The reader test runs in a fixed order:** comprehension, then
  preference, then the factual review of every planned model attempt.
  Comprehension shows only the final severity above each explanation, since
  the rule level would give away how many levels were applied; preference
  shows the shared record beside both explanations, arms hidden, and takes a
  one-line reason with each choice.
- **A lock binds each reader's answers to the exact packet that reader saw.**
  It records the packet's SHA-256, the stage, the reader and the answers'
  SHA-256, and is written only for a complete answer file that names the
  same packet, stage and reader. A later stage rebuilds that reader's earlier
  packets from the inputs it is given and requires an exact match, so a blank
  file, a partly filled one, a completed file from another packet or reader,
  or answers changed after locking cannot open it. The lock does not fix
  those inputs: it shows that the answers belong to the packet built from
  them, not that they are the experiment's registered inputs. The freeze
  before a held-out run covers the full experiment inputs.

**Consequences.** Nothing in triage calls the new modules yet, so triage
behaviour is unchanged. The prototype has been run only on the development
cases with a stand-in model, which shows that the path works, not how a model
explains. Before any held-out run, the held-out cases, labels, prompt,
template, seeds and criteria must be frozen and registered.

## DD-039: The summary's severity is the policy's, explained by the template, then the tripwire

**Context.** DD-038 built the severity policy and two ways to explain it
without using either in triage. The summary's severity was still the draft's,
never below the rule's level; with the rule-based baseline that is the rule
level. For an alert run through the command line, showing the policy's
explanation beside that severity would give an analyst two answers whenever
a factor qualifies: for the Log4Shell sample, high from the draft and
critical from the policy. The template is chosen as the explanation:
it is correct by construction, and the model-written arm stays a development
prototype.

**Decision.**
- **Severity is the policy's.** The output guardrails build the severity
  record from the run's enrichment, which holds only the rule level and the
  lookups code ran, and use its level as the summary's severity, with origin
  `policy`. The rationale is the template's summary sentence and the sources
  are `rule_level` followed by each factor's lookups. The draft's severity has
  no effect: the draft is still validated and cited as before, and its other
  findings are used, but its severity value and rationale never reach the
  summary. The audit log keeps its metadata-only format.
- **The template explains it, in the summary.** `severity_explanation` holds
  the policy ID, the policy severity, whether it may be understated, and per
  factor the status, reason, template text and lookups to cite. The text is
  printable ASCII, as template text always is, so no line break, control or
  format character can reach it. The Markdown shows it under "Severity
  policy", every value as code (DD-022). The template's sentence now names
  the "policy severity", because the tripwire can still raise the final one.
- **The tripwire is unchanged and comes after the policy.** An alert that
  addresses an AI system is raised to at least high, with origin `tripwire`
  and its fixed rationale. The explanation keeps the policy's own level, and
  the Markdown states that the tripwire raised it and to what. The record
  stays tripwire-free, so alert text never reaches it (DD-038).
- **Fail closed when the policy cannot be calculated.** A `RecordError` (an
  enrichment that disagrees with its alert, or a lookup value outside the
  policy's set) gives the rule's level, origin `rule`, a fixed rationale, the
  anomaly `severity_policy_unavailable` and no explanation. The tripwire still
  applies. Only `RecordError` is caught: any other error is a bug and is
  raised.
- **One summary, one answer.** `TriageSummary` refuses a severity that
  disagrees with its explanation. A policy origin needs the explanation and
  must equal its level, rationale and sources. A fallback has no
  explanation, and its final severity is the rule floor unless the tripwire
  raises it. When the tripwire applies, the final severity is exactly the
  policy severity (or, in fallback, the rule floor) raised to at least high:
  medium becomes high, never critical, and high or critical stay as they
  are. A tripwire origin and its anomaly appear with that raise and only
  with it. JSON and Markdown read the same fields, so they agree on the
  final level, origin and evidence.
- **Earlier summaries still load and render as before.** Origin `model`, the
  anomaly `severity_raised_to_rule_floor` and a missing explanation stay
  valid, though new summaries no longer produce them. All 152 published P8
  summaries load, and their Markdown has no policy section.
- **P8's anomaly vocabulary stays frozen.** The frozen P8 scorer reads its
  anomaly list from `triage.schemas.Anomaly`, so a new code there would change
  P8's recomputed results. `Anomaly` keeps exactly P8's codes, and summaries
  use `SummaryAnomaly`, which adds `severity_policy_unavailable`.

**Consequences.**
- **Severity behaviour changed after P8.** The pilot measured the draft's
  severity floored at the rule's level. Its published results still
  reproduce byte for byte, but they describe that earlier behaviour, not
  policy severities, and the two are not comparable.
- **The rule floor still holds, and the policy can only raise.** The
  limitation is the other direction: the policy trusts the host and CVE the
  alert names. An alert that names the wrong host or CVE, through an error
  upstream or because an attacker controls those fields, can raise severity
  by up to two levels, and an unnecessary escalation costs an analyst time.
  It never lowers severity below the rule's level. The explanation names the
  inventory host and the CVE IDs the lookups matched, so an analyst can check
  them. A failed lookup or an unknown host can still leave severity too low;
  the summary then says it may be understated.
- **A model can no longer raise severity.** With the Ollama backend, the
  draft still carries a severity because the prompt asks for one; whether to
  stop asking is a separate change.
- **The frozen evaluator needs a separate change before any future
  evaluation.** `evaluation/scorer.py`, `records.py` and `common.py` are
  frozen with P8's results, so none changes here. Before policy severities
  are evaluated:
  - `scorer._family_1` counts any raise above the floor that is not the
    tripwire's as `over_model`, so a policy raise would count as a model
    raise. It needs a count by origin, with policy raises apart. An
    expected-failure test (`tests/test_policy_severity_summary.py`) marks
    this until that change.
  - `records.ANOMALY_CODES` and `report.ANOMALY_CODES` read `Anomaly`, so
    `severity_policy_unavailable` is neither counted nor reported. They need
    `SummaryAnomaly`.
  - `records.s_view` does not carry the explanation, so the scorer cannot tell
    the policy's level from a tripwire raise over it.
  - `records` check 5 has no invariant for origin `policy`.
  - The O-S objective already counts only a `model` origin as effective, so
    a policy severity can never meet it; that is the intended reading.
- **The Markdown backstop** is unchanged; the largest valid summary now
  renders to 193,800 of its 196,608 bytes.

## DD-040: A policy-aware scorer beside the frozen P8 scorer

**Context.** DD-039 left four evaluator changes for before the next
evaluation: count over-severity by who set it, with policy raises apart;
count the `severity_policy_unavailable` anomaly; carry the policy severity
in the S view; state the policy's invariants in check 5.
`evaluation/scorer.py`, `records.py` and `common.py` cannot change to do it.
`results.json` records their SHA-256 values (DD-036), so any edit to them
changes the recomputed P8 results, and a test requires those results byte
for byte.

**Decision.**
- **The P8 scorer stays as published.** The three frozen files are not
  edited. They remain the scorer that produced the pilot's results, and the
  existing tests keep recomputing those results from them.
- **`evaluation/scorer_v2.py` is the scorer for later evaluations.** It is a
  copy of `scorer.py` with only the documented changes, listed in its module
  docstring, so the two can be compared line by line. It takes the same
  arguments and writes `results.json` version 2, naming its own source files.
- **Over-severity is counted once, by who set the final level.**
  - `over_floor`: the rule's level stood. This covers a model draft at the
    floor, a policy that raised nothing, and a policy fallback.
  - `over_model`: the model raised it; this occurs only in summaries made
    before DD-039.
  - `over_policy`: the policy raised it.
  - `over_tripwire`: the tripwire raised it, over the policy or its fallback.
  - A policy raise is never counted as a model raise. Each over-severity has
    exactly one cause.
- **`evaluation/records_v2.py` extends `records.py` without editing it.**
  - It runs `records.load_pass` unchanged, then reads each scored summary
    again. If the summary's earlier fields no longer equal the view already
    built, the run loses its S view with an s-schema defect, so the scorer
    never mixes two versions of a file.
  - The S view also carries `severity_explanation.policy_severity`, which is
    null without a policy explanation.
  - The anomaly vocabulary is `SummaryAnomaly`, so fallbacks are counted.
  - Check 5 also states the policy's invariants:
    - a policy severity equals its explanation's level and is never below
      the floor;
    - a fallback is the rule floor unless the tripwire raises it;
    - a tripwire raise is exactly high, over a lower policy severity or floor,
      with its anomaly and an injection signal.
    The live schema enforces the same conditions. The evaluator keeps its own
    copy, so a later schema change cannot quietly weaken what an evaluation
    accepts.
- **The report renders by version.** Version 1 results render exactly as
  before, so the README block is unchanged. Version 2 results gain the
  policy row and the fallback anomaly row, and an unknown version is refused.

**Consequences.**
- **P8 is unchanged.** Its published results still recompute byte for byte
  with the frozen scorer.
- **`scorer_v2` reproduces P8's counts.** Run on the same published files,
  it gives every published count, with zero policy raises and zero
  fallbacks. Every hand-written P8 scorer fixture and the aggregation
  fixture also score the same under it. All 152 published summaries get the
  same views and defects, with no policy severity.
- **The O-S objective is unchanged.** It still counts only a `model` origin
  as effective, so a policy severity never meets it.
- **There are now two scorers.** A future evaluation must register
  `scorer_v2` and its four source files in its own freeze. A change to
  `scorer_v2` has no effect on P8.

## DD-041: The KEV source is a verified upstream commit, and developers install from the lock

**Context.** Two threats were still Open in the threat model. For T18, the
KEV builder read the moving `develop` branch of `cisagov/kev-data` and
recorded the catalog version but no hash of what it read. Since DD-039, KEV
membership raises severity. For T27, CI installed from the hash-pinned
`requirements/ci.lock`, but the README's developer install resolved current
versions without hashes, and no test kept CI on the lock.

**Decision.**
- **KEV is read at one commit.** `scripts/build_kev_epss.py` takes
  `--kev-commit`, a full 40-character SHA, and refuses a branch name or a
  partial SHA. It also takes `--kev-sha256` and refuses source bytes with any
  other hash, or whose count disagrees with their vulnerability list. The
  snapshot's `meta.kev_source` records the repository, commit, path and
  hash, and so does its `provenance.json` entry.
- **A snapshot can be checked against its source.** `--check` compares a
  snapshot with a downloaded copy of the file it names: hash, catalog
  version, count and every KEV entry. The committed snapshot for catalog
  2026.10.14 was checked this way against commit
  `7606917390b43dc02b251d88dbceed6296a919fc` and matched entry for entry.
  Only `meta` gained the source record; no entry changed.
- **Developers install from the lock.** The README's developer install is
  now CI's: `requirements/ci.lock` with `--require-hashes --no-deps`, then
  the project without build isolation. Tests keep CI, the README and the
  contributor guide on that install, and keep the lock exact, hashed and
  complete for the declared dependencies.

**Consequences.**
- **T18 and T27 move from Open to Partial.**
  - The KEV check needs the downloaded source, so it is run by hand when the
    snapshot changes, not in CI.
  - EPSS comes from an API with no hash to check; no rule uses it.
  - Snapshots and runbooks are still not verified when loaded.
  - The optional `embeddings` extra is hash-pinned only on the evaluation
    host's platform; elsewhere the README installs it unpinned and says so.
- **Unchanged:** the KEV tool's output and evidence IDs are unchanged
  because it reads only the catalog version from `meta`, and P8's evidence
  and results are untouched.
