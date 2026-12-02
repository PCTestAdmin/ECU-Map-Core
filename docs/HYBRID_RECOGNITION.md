# Hybrid recognition

## Precision-first output (v0.43)

The default `recognize_hybrid(segments)` preserves the supported packed Studio
population and skips the broad inline scan when no calibrated model is supplied.
It does not claim improved accuracy over the Studio baseline. Unscored native
records remain separate. Use the independent raw union explicitly for research:

```python
raw = recognize_hybrid(segments, selection="raw")
ranked = recognize_hybrid(segments, model, selection="ranked", threshold=0)
```

The existing model-only call retains its historical ranked behavior for
compatibility; it is not the precision-first mode. The unranked default
changed intentionally. Code that needs the original union must specify raw.

For precision-first additions, train on separate local reviewed groups,
then generate complete threshold-zero ranked results for at least two
distinct calibration groups. Use the identical scan configuration:

```python
from ecu_map_core import calibrate_hybrid_precision, recognize_hybrid

policy = calibrate_hybrid_precision(
    calibration_folds, model, training_groups=training_groups,
    target_agreement=0.80, min_additions=10,
    max_novel_ratio=0.25, max_overlap=0.25,
)
result = recognize_hybrid(segments, model, selection="precision",
                          precision_policy=policy)
```

Each fold contains `segments`, `ranked`, `definitions` (reviewed packed keys)
and a caller-attested `group`. No calibration fold can share a declared
training group. The model and scan configuration are SHA-256 bound to the
policy. The target is *incremental reference agreement*, not a calibrated
probability. The policy disables additions if any fold cannot meet its
support and agreement requirements. The same bounded greedy overlap and
budget policy is applied at calibration and inference. Baseline keys are
retained, additions are capped relative to the supported Studio population,
and overlapping novel proposals are not promoted. This can miss legitimate
overlapping records. Raw and rejected results remain experimental hypotheses.
No threshold can guarantee new-family precision.

Schema 9 extends the 60-column axis-aware hybrid representation with ten
ramp, wraparound counter, periodicity, boundary continuation and repeated-row
features. These are learned evidence rather than universal rejection rules.
Construct 60 columns using hybrid_population and axis_context_features,
then hybrid_precision.precision_features. Train locally using
fit_precision_ranker(x,y), which reuses the bounded hard-nonmatch training
pipeline and verifies numeric-only model export. No trained weights or
calibration policies are included.

evaluate_hybrid_precision compares supported packed Studio keys, the observed
union and selected keys on the same mapped image. It reports exact typed
reference agreement, recall, and per-stage wall time; unconfirmed candidates
are not called false positives unless completeness is explicitly attested.
The no-model mode does not run the inline scan, so raw_union_count is null.
Compare complete results with identical segmentation, definition policy,
upstream version, environment and candidate grain. Measure held-out families,
not a random split of related revisions. Never commit private inputs, models,
policies or results.

## Raw hybrid and legacy ranking (v0.22)

The optional hybrid API runs the actual pinned ECU Studio detector
(use_definitions=False) and the independent broad inline scanner. It
unifies the two complete emitted packed populations by mapped payload
address, rows, columns, datatype and normalized byte order. It does
not identify map semantics or storage traversal solely from agreement.
Nonpacked records, candidates outside original mapped bytes, and
ranker-unsupported shapes are separately retained for audit. Original
Studio observations retain their scan base and native offset metadata.

    from ecu_map_core.hybrid import recognize_hybrid

    # For a raw BIN, supply its explicit base (zero for file offsets).
    result = recognize_hybrid([(0, raw_bytes)], selection='raw')
    ranked = recognize_hybrid([(0, raw_bytes)], private_model, threshold=.5)

For sparse HEX/S-record images pass their actual mapped segments.
Optional preserve_address_gaps=True constructs an FF-filled diagnostic
Studio input (32 MiB cap); the independent detector and features always
use original segments. Missing bytes are not recovered. The caller must
choose the same segmentation and gap mode used in training. Upstream
limits still apply, so exhaustive Studio search is unknown.

Training uses hybrid_population(data, inline_keys, studio_keys) on each
original contiguous segment, with local file-offset typed keys and
source flags. Schema 3 adds two source indicators to the existing 46
numeric features. The complete candidate population is required. No
absolute addresses, names, definitions or older model scores are used
as features. Labels are exact reference agreement, not verified
non-map/map classes. Concatenate the per-segment feature matrices only
in the private training environment; fit with
fit_ranker(x, y, hybrid=True, max_nonmatches=100000).
120 histogram gradient-boosted trees, at most 63 leaves; exact duplicate
and conflicting feature labels are handled before weighted sampling.
Numeric export is checked against sklearn; old models stay compatible
with their existing APIs, not this hybrid feature schema.

Evaluation must hold related firmware revisions together, train on
one group and measure on another, and report both exact reference
coverage and accepted-key agreement at explicit thresholds. Exclude
exact train/test feature overlap in a separate sensitivity measurement.
Nonmatches against incomplete references cannot all be called false
positives. No automatic semantic labels, verified axes or physical
conversion are claimed. This filter may reject real maps, including
upstream discoveries: rejected and unscored hypotheses remain available.
With selection='raw' the raw union is returned; it is not a curated map list.

The actual upstream engine remains a separately installed GPL-3.0-only
dependency; see STUDIO_BACKEND.md. No changes to ECU Studio AI. No private
firmware, labels, metrics, derived records, or learned weights are bundled.

### Population-shift guard

The calibrated policy records ranges of candidate density and novel score
quantiles from its calibration folds, with a bounded caller-selected tolerance.
At inference any out-of-range indicator disables all novel promotions for that
image. The guard is deliberately conservative, not a proof of out-of-distribution
status or an accuracy guarantee. Use `precision_population(data, inline_keys,
studio_keys)` to extract the exact schema-9 training matrix. For a strict
upstream package check, use `verify_studio_source=True` consistently during
calibration and inference. CI compares the actual pinned Studio baseline,
raw union and precision default on generated data with counters, repeated
blocks and legitimate affine/constant maps; those results are synthetic only.

## Local training and repeatable comparison

Use `fit_hybrid_precision_from_references(training, calibration)` for the
end-to-end local schema-9 workflow. Each entry contains segments, reviewed
mapped definitions and a caller-attested group; training/calibration digests
cannot repeat and groups must be disjoint across roles. The function returns
private numeric model and policy objects without writing files. Keep them
outside Git. Use the same scan options and upstream verification flags when
running the fitted policy. Reserve a third, untouched family for final testing.

```sh
python tools/benchmark_hybrid_precision.py local/firmware.hex local/reviewed-inventory.json --model local/model.json --policy local/policy.json --repeats 3
```

Omit model and policy to compare the raw union against the supported packed
Studio baseline. The benchmark repeats each mode on identical mapped bytes,
requires stable accepted typed keys and checks baseline equality, and reports
median wall times and aggregate reference-match metrics only. It does not
publish results. It cannot replace a head-to-head comparison against a newer
or separately configured MapNet build; unscored and strided native hypotheses
are outside the supported packed comparison grain. Use a reviewed inventory
created locally from an independently checked reference. Completeness is an
explicit caller assertion, not inferred from the presence of A2L.

## Competition-aware promotion (v0.44)

Policy schema 2 requires recalibration of earlier schema-1 policies. Novel
candidates must exceed a caller-selected minimum score (default 0.5). For
substantially overlapping novel hypotheses (intersection relative to the
shorter payload, default 0.5), scores within the margin (default 0.05)
cause abstention; a clearly stronger hypothesis vetoes its competitor.
Only candidates within the permitted baseline overlap enter competition.
A bounded comparison budget fails closed rather than silently truncating.
Each calibration group must also meet at least its own Studio reference
agreement, not merely the requested global target. This does not guarantee
held-out performance. `fit_hybrid_precision_from_references` now trains
only on novel keys, retaining the complete candidate context when computing
features. `prepare_precision_training(..., novel_only=True)` exposes this
separately. Benchmarks report novel agreement, baseline removals and net
reference gains and check exact baseline key equality across repetitions.

### Separate review queue

`rank_precision_review(segments, result, budget=2000, penalty=4.0)` orders
unresolved novel typed keys using the strongest overlapping rival's score.
It subtracts `penalty * max(0, rival_score - raw_score + margin)` where a
rival exists. The work bound and segment qualification match strict
competition; a budget failure raises rather than ranking partial evidence.
The queue never changes the precision-mode selection. Accepted alternatives
can inform the rival score but are not returned in a precision review queue.
The penalty is a tunable heuristic, not a calibrated probability. Retain all
original hypotheses for review. No private calibration parameters are shipped.
