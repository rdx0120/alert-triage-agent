# Walkthrough: following a finding back to its evidence

Two synthetic Wazuh alerts go through the command-line runner with the
rule-based baseline, so no model is needed. Steps 1 to 4 follow the ATT&CK
technique of `samples/alerts/wazuh/encoded_powershell.json` back to its
lookup. Steps 5 to 8 follow a severity raise on
`samples/alerts/wazuh/vulnerability_log4shell.json` back to the two lookups
that caused it. Run the commands from the repository root after installing
(see the README's Installation section). They need a POSIX shell, because
the CLI's audit log and `--out` need a POSIX system.

## 1. Run the alert

```bash
export TRIAGE_BACKEND=heuristic   # the rule-based baseline (also the default)
export TRIAGE_EMBEDDER=hashing    # offline stand-in; no embedding model download
RUN=$(python -m triage --format wazuh samples/alerts/wazuh/encoded_powershell.json --out out \
      | python -c 'import json, sys; print(json.load(sys.stdin)["run_id"])')
echo "run $RUN"
python -c 'import json, sys; t = json.load(open(sys.argv[1]))["technique"]; print(json.dumps(t, indent=2))' "out/$RUN.json"
```

`TRIAGE_BACKEND=heuristic` selects the rule-based baseline, which is also the
default, so no model is needed. `TRIAGE_EMBEDDER=hashing` is the offline
stand-in for the embedding model. It affects only runbook retrieval, not the
technique traced here.

The run ID is new on every run. The rest of the output is the same:

```
run 776c87816a934ac6a396f5a7f9fe2c4c
{
  "technique_id": "T1059.001",
  "name": "PowerShell",
  "basis": "rule_mapping",
  "origin": "model",
  "sources": [
    "attack_lookup:dd0dec970c683a56",
    "rule_tags"
  ]
}
```

- **`origin: model`** means the backend proposed the technique. Here the
  backend is the rule-based baseline.
- **`basis: rule_mapping`** means the label comes from the detection rule's
  mapping.
- **`rule_tags`** is the alert's own rule metadata: `rule.mitre.id` in the
  sample is `["T1059.001"]`.
- **`attack_lookup:dd0dec970c683a56`** is an ATT&CK lookup made during this
  run.

## 2. Confirm the lookup ran in this run

The audit log is append-only and holds every run, so filter it by the run ID:

```bash
python - "$RUN" <<'EOF'
import json, sys
run = sys.argv[1]
with open("logs/audit.jsonl", encoding="utf-8") as log:
    for line in log:
        rec = json.loads(line)
        if rec["gen_ai.conversation.id"] == run and rec["event.name"] == "triage.tool_call":
            print(rec["gen_ai.tool.name"], rec["triage.evidence.id"], rec["triage.tool.status"])
EOF
```

```
attack_lookup attack_lookup:dd0dec970c683a56 ok
asset_context asset_context:4689ae15c5d16ae3 ok
runbook_search runbook_search:806f1acb84f913bc ok
runbook_detail runbook_detail:58fe07b4f78cf07e ok
```

Run steps 1 and 2 again and the log holds both runs, but the filter still
prints only the four lookups of the new run.

**What this proves:** the ATT&CK lookup ran in this run and succeeded. The log
records only metadata, so it does not show what the lookup returned.

## 3. See what the lookup returns

**This snippet uses an internal API** (`triage.tools.build_tools` and
`triage.tools.registry.run_tool`), not a documented interface, so it may
change.

```bash
python - <<'EOF'
from triage.tools import build_tools
from triage.tools.registry import run_tool
r = run_tool(build_tools(), "attack_lookup", {"technique_id": "T1059.001"})
print(r.evidence_id, r.status, r.data["name"], r.data["tactics"])
EOF
```

```
attack_lookup:dd0dec970c683a56 ok PowerShell ['execution']
```

**What this proves:**
- **The evidence ID** is the tool name plus a hash of its arguments, so it
  identifies which lookup was made: `attack_lookup` for `T1059.001`.
- **Repeating the lookup** against the same local ATT&CK snapshot shows what
  it returns: technique `T1059.001`, PowerShell, under the Execution tactic.

## 4. Why the summary was allowed to say this

Before accepting a technique, the output guardrail requires it to be:
- current in the local ATT&CK snapshot;
- looked up and shown in this run;
- cited by its lookup or the rule's tags (DD-019).

T1059.001 meets all three. Otherwise the rule's technique would have been
used and the rejection flagged.

## What this does not show

The technique label describes the detection rule's mapping, and the evidence
shows that the lookup was made and what it returns. **Neither establishes that
PowerShell actually ran on the host.** That is a question for the underlying
event data and the analyst.

The rest of the summary follows the same pattern:
- **the asset facts** cite `asset_context:4689ae15c5d16ae3`;
- **the next step** cites `runbook_search:806f1acb84f913bc`.

`out/<run_id>.md` shows the same sources, and labels the next steps as model
output that code has not verified. With the default embedding model in place
of the hashing stand-in, the runbook result may differ.

## 5. Run an alert whose severity is raised

The Log4Shell sample is a Wazuh vulnerability alert for CVE-2021-44228 on
host `CLINIC-PORTAL01`. Its rule level, 13, maps to `high`. With the
variables from step 1 still set:

```bash
RUN=$(python -m triage --format wazuh samples/alerts/wazuh/vulnerability_log4shell.json --out out \
      | python -c 'import json, sys; print(json.load(sys.stdin)["run_id"])')
echo "run $RUN"
python -c 'import json, sys; print(json.dumps(json.load(open(sys.argv[1]))["severity"], indent=2))' "out/$RUN.json"
```

```
run 27d58c71d0674771a538c422d982a5bf
{
  "value": "critical",
  "rule_floor": "high",
  "origin": "policy",
  "rationale": "Policy severity critical, from rule level high: 2 factors qualify for a raise and 1 level is applied, capped at critical.",
  "sources": [
    "rule_level",
    "asset_context:cfcc5c29c26527dd",
    "kev_epss_lookup:00270fc4a5c52b30"
  ]
}
```

The rule said `high` and the summary says `critical`. **`origin: policy`**
means code calculated the level from the rule level and two lookups
(DD-039). The backend's draft severity is not used. `out/$RUN.md` explains
each factor in text that code writes from the same record:

```
- Severity: ` critical ` (rule floor ` high `; origin ` policy `)
...
### Asset

~~~text
The asset lookup found CLINIC-PORTAL01 with criticality critical and exposure internet-facing, which qualifies for a one-level raise. Either qualifying factor alone reaches critical, so the cap absorbs the second raise.
~~~

Status ` qualifies `; reason none. Sources: ` asset_context:cfcc5c29c26527dd `

### KEV

~~~text
The KEV catalog (2026.10.14) lists CVE-2021-44228 as known exploited, which qualifies for a one-level raise. Either qualifying factor alone reaches critical, so the cap absorbs the second raise.
~~~

Status ` qualifies `; reason none. Sources: ` kev_epss_lookup:00270fc4a5c52b30 `
```

## 6. Confirm both lookups ran in this run

Run the filter from step 2 again with the new run ID. It prints:

```
asset_context asset_context:cfcc5c29c26527dd ok
kev_epss_lookup kev_epss_lookup:00270fc4a5c52b30 ok
```

## 7. See what the lookups return

This uses the same internal API as step 3:

```bash
python - <<'EOF'
from triage.tools import build_tools
from triage.tools.registry import run_tool
tools = build_tools()
a = run_tool(tools, "asset_context", {"host": "CLINIC-PORTAL01"})
print(a.evidence_id, a.status, a.data["criticality"], a.data["exposure"])
k = run_tool(tools, "kev_epss_lookup", {"cve": "CVE-2021-44228"})
print(k.evidence_id, k.status, k.data["in_kev"], k.data["kev_catalog_version"])
EOF
```

```
asset_context:cfcc5c29c26527dd ok critical internet-facing
kev_epss_lookup:00270fc4a5c52b30 ok True 2026.10.14
```

**What this proves:** the evidence IDs match the summary's, and the local
inventory and KEV snapshot hold the values the explanation states.

## 8. Why the level is critical

The policy starts at the rule's level. It adds one level for a high-value
asset (criticality high or critical, or internet-facing) and one for a CVE
in KEV, and caps the result at critical. Both factors qualify here, and
either alone would reach critical. Missing information never raises the
level; the summary marks it as possibly understated instead. EPSS, CVSS and
the alert's own text are not used. After the policy, the injection tripwire
still raises an alert that addresses an AI system to at least high.

**What this does not show:** that the host is actually vulnerable or was
exploited. The level rests on the host and CVE the alert names. An alert
that names the wrong ones is raised too, which costs an analyst time, but
severity never drops below the rule's level.
