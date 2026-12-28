# Recognition Intelligence (experimental 0.52.0)

This optional review engine joins the seven evidence channels in one
mapped-image workflow. It is read-only and requires the `headless` extra
(NumPy). The existing default unified scanner and its candidates/review
populations are unchanged. The new `intelligence.preferred` collection
is a **review priority**, not a verified map inventory or a calibrated
probability. No proprietary samples or trained model are shipped.

| Channel | Implemented behavior |
| --- | --- |
| Axis fingerprinting | Directed monotonic knot and step profiles invariant to positive affine scaling; complete or contiguous partial comparison (ambiguous repeated patterns reported); common fingerprints indexed across distinct payload addresses. |
| Shape competition | Same-start curves, tables, dimensions, encodings and endianness compete on one score; explicit or learned typed alternatives can be examined within bounded mapped storage. A generated alternative is review-only. |
| Surface analysis | Directional gradients, second differences, local spikes, plateau fractions, normalized raster and constant/degenerate handling; column-major supported when supplied by independent evidence. |
| Cross-firmware learning | Local, reviewed structural prototypes from multiple software versions; match by family, shape, axes and normalized surface, excluding the target version and mapped digest. Identity conflicts abstain. |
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
  identical mapped digests are rejected at training time.
- A preference requires original structural evidence plus either supported
  axis-bearing cross-version matches or independent reviewed lookup evidence.
  It is suppressed for near ties, unresolved layouts, missing rivals and
  truncated input. Negative evidence cannot rewrite or delete an original
  detection. The profile identity is a similarity label, not a function name.
- Prototype matching currently compares equal shapes. The standalone
  axis comparison supports partial knots; cross-version matching does not
  automatically regrid resized maps. Axis reuse counts rounded full-profile
  fingerprints, not all approximate matches.
- Affine scaling is only a hypothesis; raw bytes do not establish units.
  Nonlinear conversions, identity conflicts, conflicting conversions,
  extrapolated ranges and unknown table order yield no scale recommendation.
- Expanded alternatives are tested **at existing payload starts**, not every
  arbitrary offset; they cannot be preferred merely from learned geometry.
- Limits cover candidate count, cell decoding, comparisons and inline
  reconstruction. Budget exhaustion raises instead of returning a partly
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
