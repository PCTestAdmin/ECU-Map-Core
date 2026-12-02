# Ranked code descriptors (v0.32)

The optional code-ranking path turns the original pre-fusion ECU Studio
TriCore descriptors into a separately ranked autonomous evidence stream.
It does not alter the Studio scanner, the hybrid candidate population or
reference-assisted results.

```python
import json
from pathlib import Path
from ecu_map_core import recognize_hybrid, recognize_code_ranked

hybrid = recognize_hybrid(segments)
model = json.loads(Path("private_code_model.json").read_text())
code = recognize_code_ranked(
    segments, model, threshold=0.8,
    hybrid=hybrid, preserve_address_gaps=True,
)
for row in code["new_candidates"]:
    print(row["address"], row["shape"], row["code_rank_score"])
```

The model is never bundled. Install the pinned original recognition backend
and the learning dependencies as documented elsewhere.

## Candidate population

`recognize_code_descriptors()` calls the actual pinned ECU Studio TriCore
call-descriptor and cell-width routines before later surface/overlap fusion.
It retains resolved payload geometry, parsed axis storage, routine/call
provenance and unresolved integer signedness alternatives. v0.32 adds bounded
numeric summaries of the already-parsed axes (endpoints, span, step
regularity and monotonicity) plus generic routine-evidence flags. The original
upstream repository remains unchanged.

The code ranker supports integer payload hypotheses with rows/columns up to
64 in this learned schema. Wider or future descriptor types must use another
schema rather than silently coercing features. Unsupported architecture
images simply produce no descriptors.

## 74 local numeric features

The first 38 columns reuse the existing payload and local-byte-context
features. The remaining 36 include:

- geometry and signed/unsigned interpretation;
- number of code call sites;
- record, prelookup and pointer-descriptor provenance;
- whether routine loads established cell width or signedness;
- plateau/blank axis state and function-level prelookup evidence;
- curve-record evidence;
- number of typed candidates sharing the routine/data start; and
- X/Y count, width, endpoint magnitude, span, repeated-step share,
  monotonicity and step regularity.

Absolute addresses and routine identifiers are used only for local grouping.
They are not numerical model inputs. No A2L names, target references,
physical units or old rank scores enter the features.

## Schema migration (v0.35)

Code models now require schema 2: routine reuse is scan-segment-qualified and unknown/pointer routines contribute zero reuse. Retrain schema-1 weights locally; they are rejected explicitly. Valid out-of-domain geometries remain in `unscored`, raw unresolved rows and segment reports are retained, and an empty population is valid.

## Local model

`fit_code_ranker()` trains a bounded Extra Trees classifier and exports only
numeric tree nodes. The default has 240 trees, minimum leaf size 3 and fixed
random state. `score_code_features()` uses vectorized local traversal and
verifies the model schema, tree bounds and finite feature matrix. Training
checks the portable output against scikit-learn probabilities. Keep learned
parameters private.

`rank_code_descriptors()` can receive an existing hybrid result. Exact typed
keys are annotated as accepted, rejected, unscored or not detected by the
blind hybrid result; the hybrid result is never changed. `new_candidates`
contains only accepted code-ranked keys absent from the complete prior hybrid
population. This makes incremental autonomous coverage auditable.

## Evaluation requirements

Evaluate code-bearing ECU lineages separately from images where the code
descriptor path yields nothing. Hold related revisions together. Report raw
code-only candidate agreement, selected code-only agreement, recall of
additional reference keys, and thresholds. Do not mix code-ranked hits with
reference-assisted family/template metrics. Exact typed key agreement does
not verify the function, name, axis linkage, unit, scaling or traversal.

The current development model was selected using a small number of private
code-bearing lineage groups; independent ECU families are required before
treating its threshold behavior as production evidence. A high score is not
a calibrated probability.

No private firmware, references, extracted features, benchmark values or
trained weights are committed. ECU Studio AI itself is not modified.
