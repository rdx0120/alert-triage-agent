# Walkthrough: following a finding back to its evidence

This takes one synthetic Wazuh alert,
`samples/alerts/wazuh/encoded_powershell.json`, through the command-line
runner with the rule-based baseline. It then follows the summary's ATT&CK
technique back to the lookup that supports it. Run the commands from the
repository root after installing (see the README's Installation section).
They need a POSIX shell, because the CLI's audit log and `--out` need a POSIX
system.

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
