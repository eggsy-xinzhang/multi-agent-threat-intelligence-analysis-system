# Evaluation Workflow

## 1. Generate the scenario-isolated AIT-ADS pilot set

Run from `backend/`:

```powershell
.\.venv\Scripts\python.exe -m eval.ait_ads `
  --root "D:\alert dataset" `
  --dataset-out eval\data\ait_ads_pilot_candidates.json `
  --manifest-out eval\data\ait_ads_pilot_manifest.json `
  --limit 150
```

The stable selection keeps complete scenarios together:

- pilot/dev scenarios: harrison, wardbeck
- reserved scenarios: fox, russellmitchell, santos, shaw, wheeler, wilson

These scenarios were inspected while the converter was improved, so they are explicitly
`evaluation_role=pilot`, `split=dev`; they are not an independent holdout. The converter
uses the product alert parser, aggregates every occurrence before deterministic stratified
sampling, and retains source paths, IOC roles, phase counts, provenance samples, and full
source-file SHA-256 hashes. The current frozen artifact contains 80 domains and 70 IPs;
35 candidates occur only in attack windows, 62 only in background, and 53 in both. All
labels remain `unknown/requires_expert_label`. This is a purposive stratified pilot sample,
not a population-prevalence estimate.

## 2. Run a pilot comparison under one sealed OSINT snapshot

First export and seal the cache captured during the approved collection phase:

```powershell
.\.venv\Scripts\python.exe -m eval.snapshot export `
  --db sqlite:///eval/results/capture.db `
  --output eval\data\osint_snapshot.json
```

The snapshot contains exact `source+target` responses and a canonical content hash. Import
the same sealed file into a separate DB for every runner:

```powershell
.\.venv\Scripts\python.exe -m eval.runner --dataset eval\data\ait_ads_pilot_candidates.json --splits dev --runner b0 --snapshot <sealed-snapshot.json> --eval-db sqlite:///eval/results/pilot-b0.db --output eval\results\ait_ads_pilot
.\.venv\Scripts\python.exe -m eval.runner --dataset eval\data\ait_ads_pilot_candidates.json --splits dev --runner b1 --snapshot <sealed-snapshot.json> --eval-db sqlite:///eval/results/pilot-b1.db --output eval\results\ait_ads_pilot
.\.venv\Scripts\python.exe -m eval.runner --dataset eval\data\ait_ads_pilot_candidates.json --splits dev --runner system --snapshot <sealed-snapshot.json> --eval-db sqlite:///eval/results/pilot-system.db --output eval\results\ait_ads_pilot
```

`strict_replay` now applies to B1 as well as the Proposed System; a snapshot miss becomes
`tool_unavailable` and never falls back to the network. Formal `holdout` execution is rejected
unless it also has a snapshot, a model freeze ID, decisive expert labels, and a clean worktree.

## 3. Export a blinded expert-review packet

```powershell
.\.venv\Scripts\python.exe -m eval.expert_review export `
  --run b0=<b0-run.json> `
  --run b1=<b1-run.json> `
  --run system=<system-run.json> `
  --sample-size 30 `
  --evaluation-role pilot `
  --output-dir eval\results\expert_review
```

The exporter stratifies cases by scenario group, attack/background/mixed context, and IOC
type. It rejects unequal dataset/config/code/snapshot hashes. Give reviewers
`expert_review_packet.json` and separate copies of
`expert_ratings_template.csv`. Keep `expert_review_key.json` with the coordinator.
At least two experts must independently score Accuracy, Completeness, Grounding,
Attribution, and Recommendations from 1 to 5; `N/A` is allowed when a dimension is
genuinely inapplicable. Export one packet per reviewer with `--reviewer-id` so order differs,
while keeping the coordinator-only `--blind-seed` secret and shared.

The canonical presentation schema does not change B0/B1 semantics: both frozen baselines
remain verdict-less by design. Expert report-quality scores are comparable across all three
systems, but verdict accuracy is reported only for verdict-capable outputs. A future
three-way verdict experiment requires a separately pre-registered evaluation adapter and
must not modify `run_fixed_pipeline()` or silently redefine B0.

## 4. Aggregate completed ratings

```powershell
.\.venv\Scripts\python.exe -m eval.expert_review aggregate `
  --key eval\results\expert_review\expert_review_key.json `
  --ratings <reviewer-1.csv> `
  --ratings <reviewer-2.csv> `
  --output-dir eval\results\expert_review
```

The result contains per-system summaries, pairwise linear-weighted Cohen kappa,
ordinal Krippendorff alpha, paired effect sizes, sign-flip tests with Holm correction,
and scenario-cluster bootstrap 95% CIs. Pilot results must remain labelled as pilot.

## 5. Generate the formal auditability report

Every Proposed System case now carries the full deterministic `audit-v2` artifact,
including its profile and not-applicable checks, for the complete input-to-output chain.
Aggregate a system runner output with:

```powershell
.\.venv\Scripts\python.exe -m eval.report --input <system-run.json>
```

The `Formal Auditability & Observability` section reports `complete_rate`,
`mean_audit_score`, `total_broken_links`, and per-check pass rates for investigation
identity, trace sequence, causal decisions, one-to-one tool/evidence links, bounded LLM
contexts, runtime observability, scoring replay from the frozen run manifest,
report-claim grounding, and terminal output. B0/B1 show `not applicable` because they do
not implement the three-agent supervisor trace. `semantic_grounding_status=not_evaluated`
means an independent human semantic-support review is still required.

For optional TruLens LangGraph span recording:

```powershell
uv sync --extra observability
```

Then set `observability.trulens_enabled: true` and `observability.failure_mode: strict`
in `config.yaml` for a formal run. TruLens is a side-channel only; frozen experiments
must still retain the append-once deterministic `audit-v2` output.
