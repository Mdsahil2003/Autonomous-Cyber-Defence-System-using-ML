# Sentinel SOC production holdout specification

Use a labeled export from the intended deployment and keep it sealed while choosing the model, extractor, and thresholds. Preserve the source and label provenance outside Git. The bundled NSL-KDD files already informed development. The legacy security log has only three generic feature columns and a severity field.

## Data and provenance

- Export a UTF-8 CSV with exactly the 41 named telemetry fields in models/feature_order.json plus row_id, group_id, observed_at, and label.
- Keep raw categorical strings and finite counts/rates with the same definitions and units as the HTTP contract. Record the extractor version and where each feature comes from. Require each field to be available at the actual decision time. For example, record which sensors supply connection aggregates and host or authentication indicators. An unavailable signal needs instrumentation or a new model contract rather than a zero fill.
- Use stable unique row IDs and group IDs that keep related activity together. Document the grouping rule and overlap audit. Record observed_at in UTC ISO 8601 and use a later, non-overlapping window with representative sensors, shifts, and normal traffic. Record collection dates, sites or source populations, sampling policy, and affected deployments.
- Use normal, DoS, Probe, R2L, and U2R labels from an independent review protocol. Record definitions, evidence used and how disagreements are adjudicated. Keep subtype and evidence details in the private label manifest. Review ambiguous historical mappings, especially the local mailbomb-to-U2R mapping, before comparing class metrics.
- Document distinct incidents per rare class and avoid sampling many rows from a single incident as independent evidence. Use the proposed support and sampling design below as a starting point. Set final support based on target precision, group diversity and the expected alert rate.

## Preregister acceptance

Agree on the expected daily volume of normal records and analyst capacity for false alerts. The approved false-positive rate must fit the ratio of the false-alert allocation to expected normal daily volume. Agree on minimum recall by class based on the consequences of a miss and record the label support needed for those decisions. The historical 2.74% false-positive rate is the development comparison cap. Approval of production thresholds is pending.

Write a JSON plan with the following keys before anyone scores the sealed holdout.

| Key | Value |
| --- | --- |
| approval_reference, operational_basis | Approval record and rationale for the limits and support |
| provenance, extractor_version, label_protocol | Data source, extraction version and independent labeling procedure |
| holdout_sha256, development_sha256 | SHA-256 digests of the sealed CSV and locked model development JSON |
| development_cutoff, holdout_start, holdout_end | UTC dates/times, with cutoff strictly before the start and an exclusive end |
| development_group_file, development_group_sha256 | Private newline-delimited development group manifest relative to the plan, and its SHA-256 |
| minimum_class_support, minimum_recall | Objects keyed by normal, DoS, Probe, R2L and U2R |
| maximum_false_positive_rate | Approved fraction between zero and one |

```powershell
& $python -B src/soc_model_review.py --output '<new-development-result.json>'
& $python -B src/soc_model_review.py --holdout '<sealed.csv>' --plan '<approved-plan.json>' --development-results '<locked-development-result.json>' --freeze-manifest '<manifest.json>' --output '<new-acceptance-result.json>'
```

The evaluator checks hashes, support, timestamps, groups, categorical coverage and exact-feature overlap with the historical sources. It loads the frozen candidate with the recorded runtime and writes class counts, a confusion matrix, precision, recall, macro F1, false-positive rate and latency. Review provenance, label validity and confidence intervals independently. Keep analyst review on during candidate validation. Any change made after reading final performance requires a new acceptance holdout.
## Frozen candidate and proposed limits

The pipeline in `models/soc_acceptance_v1/candidate.joblib` contains the fitted preprocessing and classifier. Its SHA-256, threshold policy, source and baseline hashes, and runtime versions are recorded in the accompanying `manifest.json`. Record the manifest hash in the approval. If the software, threshold policy or frozen files change, freeze again and arrange a new untouched acceptance set when scoring has already occurred.

The following proposed operating assumptions require approval or replacement before scoring. They describe analyst capacity and response time for a possible deployment.

| Limit | Proposal and operating basis |
| --- | --- |
| R2L recall | 95% Wilson lower bound at least 85%, to cap the supported miss rate at 15% for remote access cases |
| U2R recall | 95% Wilson lower bound at least 90%, reflecting the higher impact of missed privilege escalation |
| Other class recall | At least 80% by the same lower-bound rule for DoS and Probe, and 99.5% for normal under the false-alert budget |
| False-positive rate | 95% Wilson upper bound at most 0.5%, based on a working assumption of 10,000 normal decisions and capacity for 50 false alerts per day |
| Minimum support | 10,000 independent normal groups and 200 independent groups per attack class, one preselected record per group. At 200 groups, a measured 95% recall has a Wilson lower bound near 91% |
| Classifier latency | p95 at most 75 ms for warmed single-record classification on the intended CPU. The remaining 175 ms of a provisional 250 ms request target covers transport, auth, SQLite, and scheduling |

Record the CPU, Python/runtime versions, expected volume and burst concurrency, approved class minima and analyst capacity before evaluating. Confirm that the one-record-per-group sampling rule represents the unit that drives alert workload. For correlated observations, use a preregistered clustered design and evaluator revision. The present evaluator reports row-level intervals and distinct group counts and requires independent groups for a passing gate. Undefined precision intervals are null.

Add `freeze_manifest_sha256` and `maximum_p95_latency_ms` to the approved plan. Run the two models on precisely the same sealed rows. Classification latency covers preprocessing and label selection on the same up-to-500 equally spaced rows, outside HTTP and SQLite.

```powershell
$manifest = 'models/soc_acceptance_v1/manifest.json'
Get-FileHash -Algorithm SHA256 $manifest
& $python -B src/soc_model_review.py --holdout '<sealed.csv>' --plan '<approved-plan.json>' --development-results models/soc_model_review.json --freeze-manifest $manifest --output '<new-acceptance-result.json>'
```

To recreate a freeze into a new directory, use the package versions and platform in the manifest and run `& $python -B src/soc_acceptance.py --freeze '<new-directory>'`. Retain the originally approved bytes for acceptance. The report records per-class precision and recall, both confusion matrices, false-positive rates and 95% Wilson intervals, and measured latency for each model.