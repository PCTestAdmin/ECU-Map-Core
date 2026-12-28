# Recognition Intelligence (experimental 0.53.0)

This optional review engine joins the seven evidence channels in one
mapped-image workflow. It is read-only and requires the `headless` extra
(NumPy). The existing default unified scanner and its candidates/review
populations are unchanged. The new `intelligence.preferred` collection
is a **review priority**, not a verified map inventory or a calibrated
probability. No proprietary samples or trained model are shipped.

| Channel | Implemented behavior |
| --- | --- |
| Axis fingerprinting | Directed monotonic knot and step profiles invariant to positive affine scaling; complete or contiguous partial comparison (ambiguous repeated patterns reported); common nonuniform fingerprints indexed by axis role across distinct, nonoverlapping payloads. |
| Shape competition | Same-start curves, tables, dimensions, encodings and endianness compete on one score; explicit or learned typed alternatives can be examined within bounded mapped storage. Substantially overlapping original hypotheses compete across different starts as well. A generated alternative is review-only unless independent counted-layout recovery is explicitly enabled and succeeds. |
| Surface analysis | Directional gradients, second differences, local spikes, plateau fractions, normalized raster and constant/degenerate handling; column-major supported when supplied by independent evidence. |
| Cross-firmware learning | Local, reviewed structural prototypes from multiple software versions; match by family, axes and normalized surface, including different knot resolutions with explicit table order. Exclude target version, mapped digest and relocated identical segment content. Identity conflicts abstain. |
| Negative learning | Explicitly disproved typed records become negative prototypes; multiple version votes veto preference. Unlabeled observations are not negative samples. |
| Automatic scaling | Fit affine physical = factor * raw + offset to paired reviewed values; verify held-out unique raw levels and all input pairs; require consistent units, factors, offsets, encoding, known storage order for 2D and target raw range covered by every agreeing source. |
| Ensemble recognition | A capped structural scanner vote, code and reference evidence, axis reuse, surface quality and positive/negative version consensus. Same-start near ties, layout conflicts, incomplete scans and omitted competitors abstain. |

## Run without private data

```python
from ecu_map_core import recognize_unified

result = recognize_unified(
    segments,
    intelligence_options={
        "alternative_layouts": [
            ((1, 16), "uint16", "little"),
            ((4, 4), "uint16", "little"),
            ((4, 4), "int16", "big"),
        ],
    },
)
for hypothesis in result["intelligence"]["candidates"]:
    print(hypothesis["address"], hypothesis["shape"],
          hypothesis["rank_score"], hypothesis["status"])
```

Axis layouts are recovered from counted inline records when necessary.
Conflicting axis addresses and storage orders remain unresolved.
Curves with fewer than three knots, repeated or flat axes cannot have
a distinctive monotonic fingerprint. Smoothness alone is not enough for
preferred status; a raw row-major view of unknown order is not verified
physical geometry. Constant maps remain reviewable, not automatically
excluded as false positives.

## Learn privately from reviewed sources

Each source is a mapped segment sequence and a definition document bound to
the mapped digest. A stable identity is explicitly assigned by the reviewer,
not guessed from a file name. Family and software version are also
caller-attested. Two versions are the minimum support by default.
Different versions of the same underlying firmware are not necessarily
independent validation data.

```python
from ecu_map_core import fit_recognition_profiles, recognize_unified
from ecu_map_core.context_transfer import mapped_digest

# For each independently reviewed software version:
source = {
    "family": family_id,
    "version": version_id,
    "segments": source_segments,
    "definitions": {
        "address_kind": "mapped_addresses",
        "image_sha256": mapped_digest(source_segments),
        "candidates": reviewed_rows,
    },
}
# Each positive row includes:
# address, shape=[ny,nx], datatype, byte_order, reviewed=True,
# verdict="positive", identity=stable_reviewed_id
# Optional: axes=[{address,count,datatype,byte_order}, ...] (X then Y),
# storage_order="ROW_DIR" or "COLUMN_DIR", physical_values (raw storage
# order), unit. Negative rows require reviewed=True and verdict="negative";
# no identity or physical values are needed.

model = fit_recognition_profiles([source, another_reviewed_source])
result = recognize_unified(
    target_segments,
    intelligence_options={
        "profiles": model,
        "family": family_id,
        "target_version": target_version_id,
        "learned_alternatives": True,
        "recover_generated_layouts": True,  # optional, requires actual counted header
    },
)
preferred = result["intelligence"]["preferred"]
```

Alternatively apply `review_intelligent_candidates(segments, result, ...)`
to a previously generated digest-bound population. The original population
is never mutated. The model is process-local; there is no persistence format
or automatic training from unreviewed user corrections. Keep the references,
model and output private.

### Decision policy and limitations

- The rank score is a fixed, documented heuristic, not model probability.
  Positive and negative votes are counted per caller-supplied version and
  identical mapped digests and identical ordered segment bytes are rejected at training time. Relocating the same bytes does not create independent support. This check does not establish independence for modified or differently segmented copies.
- A preference requires original structural evidence plus either supported
  axis-bearing cross-version matches or independent reviewed lookup evidence.
  With explicit generated recovery, a unique counted inline layout and
  cross-version axis-bearing support may also qualify a newly generated key.
  It is suppressed for near ties, unresolved layouts, missing rivals and
  truncated input. Cross-start overlap with a comparable eligible rival
  also blocks preference (default overlap is 75% of the shorter payload).
  Negative evidence cannot rewrite or delete an original
  detection. The profile identity is a similarity label, not a function name.
- Exact-shape matching compares canonical surfaces when explicit storage
  order is available. Resized positive prototypes now compare surfaces in
  both directions at their native nonuniform axis knots, for changes up to
  2x per dimension (maximum 4096 cells per native surface). Unknown table
  order, opposite axis direction and excessive native residual abstain.
  Resized negative and scaling transfer are deliberately disabled. Pass
  `allow_resized_profiles=False` for the previous equal-shape behavior.
  Axis reuse counts rounded full-profile fingerprints by role, excludes
  generic uniform axes and overlapping payloads, and is not an all-pairs
  approximate search.
- Affine scaling is only a hypothesis; raw bytes do not establish units.
  Nonlinear conversions, identity conflicts, conflicting conversions,
  extrapolated ranges and unknown table order yield no scale recommendation.
- Expanded alternatives are tested **at existing payload starts**, not every
  arbitrary offset; they cannot be preferred merely from learned geometry.
  Set `recover_generated_layouts=True` to validate actual inline count and
  axis bytes for alternatives; preference still needs reviewed profile
  consensus. This never changes the original discovery population.
- Limits cover candidate count, cell decoding, comparisons, native-grid
  interpolation (`max_resized_cells`), overlap pair checks
  (`max_overlap_checks`) and inline reconstruction. Budget exhaustion raises instead of returning a partly
  ranked population. The default engine has no extra processing cost.
- Separate holdout firmware families and real reference definitions are
  needed to measure precision, recall and false-positive reduction.

## Synthetic regression

`tests/test_intelligence_benchmark.py` constructs four geometries (3×4,
4×6, 5×7, 8×4) with two training versions each and five held-out synthetic
versions per geometry. Twelve valid same-start shape competitions receive
the intended table preference; four noisy cases and four ambiguous
signed/unsigned cases abstain. No wrong preference occurs in these twenty
generated cases. This is a controlled regression, **not real ECU accuracy**.
Additional tests cover partial axes, smooth and spiky surfaces, digest and
version exclusion, conflicting identities and units, range limits, negative
vetoes, axis reuse, learned alternatives and resource
budgets.


## 0.53.0 regression: resized axes and shifted payloads

`tests/test_recognition_geometry.py` adds a 30-case synthetic holdout over
five different source/target grid pairs. Each source pair has two software
versions, with nonuniform axes and explicit row/column storage orders.
The equal-shape-only comparison prefers 0 of 15 valid changed-resolution
maps. With resized matching enabled, all 15 receive the intended preference.
The other 15 cases contain localized spikes, reversed axes or unknown table
storage order; all abstain. No wrong preference occurs in this controlled
test. Separate regressions test relocation leakage, known row/column
changes, generic uniform-axis reuse, overlapping shifted payloads and
resource budgets. A learned 3×4 alternative can be recovered when a 1×12
start hypothesis was all that was originally supplied; corrupting the
independent count field prevents recovery. These tests are synthetic and
do not establish real ECU accuracy.
