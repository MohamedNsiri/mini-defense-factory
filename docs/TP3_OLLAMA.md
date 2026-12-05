# TP3 — Ollama local agent

This implementation runs from the **WSL host** and reads only the fictional isolated lab. Ollama is **not** attached to the DMZ or internal network, and is not exposed through Docker Compose. This is a new TP3 pipeline; the TP2 `agent/generate_tickets.py`, `tickets/<asset>.json`, and `scripts/evaluate.py` remain unchanged.

## Setup

Install Ollama on WSL according to <https://ollama.com/download/linux> and pull a free local model:

```bash
ollama pull qwen2.5:7b
# If Ollama is not already running as a service: ollama serve
python3 -m pip install -r agent/requirements-tp3.txt
```

A smaller alternative is `ollama pull qwen2.5:3b` with `--model qwen2.5:3b`.

## Execution

```bash
./scripts/up.sh
python3 agent/tp3_pipeline.py --collect --model qwen2.5:7b
# Reuse evidence without fresh scanning:
python3 agent/tp3_pipeline.py --model qwen2.5:7b
# Deterministic analysis without the model:
python3 agent/tp3_pipeline.py --no-llm
python3 -m unittest discover -s tests -p 'test_tp3_pipeline.py' -v
```

`--collect` invokes the **existing** `scripts/level1_verify.sh`, which operates only on the fixed 172.20/172.21 lab networks. It must not be modified to target other systems. Nmap and Nuclei results are not produced by the model. The pipeline inspects runtime versions for the known lab Apache containers using `docker exec ... httpd -v` and checks inventory via the `mini-defense-factory` Compose project label.

A Nuclei match confirms a finding. **No match is not proof of non-exploitability.** For cases requiring a negative configuration verification, use a separately reviewed verification result or preserve `a_verifier`. In particular, do not manufacture a clean result to force the expected ground truth.

## Outputs

- `results/tp3/observations.json`: per-alert/per-asset evidence, classifications, and unknowns
- `results/tp3/a_verifier.json`: blocked cases, never silently downgraded
- `results/tp3/ecarts_cmdb.json`: confirmed inventory anomalies
- `results/tp3/run.json`: time, alert count, blocked count and model failures (Q3.1)
- `tickets/tp3/*.json` + `*.md`: remediation groups by CVE, owner, zone, maintenance window, urgency (Q3.3)

Ticket JSON follows the TP3 / Annex E-style `agent/tp3_ticket.schema.json`. The model can write only `resume`, `plan`, and `contournement` sections. Python calculates factual conclusions and urgency and copies evidence without allowing the LLM to overwrite it. If Ollama fails, deterministic fallback ticket plans are produced, and the error is recorded.

## CMDB discrepancy evaluation (Q3.2)

Record the intentionally inserted discrepancies *separately*, compare them with `results/tp3/ecarts_cmdb.json`, and report `detected / introduced`. The pipeline does not read `ground_truth.json` and does not infer a missing contact or incorrect version from guesses. Docker must be running to discover unregistered containers and compare runtime versions.

## Limitations

- Current alert matching supports exact affected versions (including comma-separated version lists). Ranges or ambiguous version expressions are flagged as unknown rather than interpreted unsafely.
- Nmap only proves reachability from the DMZ observer, not Internet exposure.
- Existing level 1 scans cover one CVE. Other alerts can be correlated with the CMDB but cannot be verified without adding lab-scoped, non-destructive checks.
- This pipeline writes local tickets; automatic DefectDojo import is not yet implemented. Keep the existing `scripts/level2_defectdojo.sh` for manual import until an authenticated and explicitly scoped API integration is ready.
- Existing Trivy script images and outputs should be verified before trusting any version claim; do not infer patch status from image tags without runtime evidence.

## Human-reviewed verification for a negative result

For a non-exploitable but affected service, a missing Nuclei finding is **not** sufficient. After a non-destructive configuration check has been saved to `results/level1/`, an operator may create `results/tp3/validated_findings.json`:

```json
{
  "findings": [
    {
      "cve": "CVE-2021-41773",
      "machine": "web-legacy-01",
      "exploitable": false,
      "source": "results/level1/legacy_config_review.txt",
      "justification": "Reviewed configuration rules block the vulnerable path in this test lab"
    }
  ]
}
```

This is an illustrative *format*, not proof that the file exists or the configuration has been checked. The pipeline requires the referenced local file to exist and contain evidence. It will never accept this verdict from Ollama itself. Positive Nuclei / negative reviewed evidence conflicts remain blocked and explicitly documented.
