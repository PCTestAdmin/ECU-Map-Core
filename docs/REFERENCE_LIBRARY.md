# Reference intelligence library (v0.29)

The optional reference-assisted pipeline adds a graded packed-reference
inventory, local multi-landmark alignment and a combined review library.
It leaves the autonomous Studio/independent hybrid population and models
unchanged.

## 1. Prepare source references locally

```python
from ecu_map_core import ingest_reference_inventory, recognize_reference_library

segments, definitions = ingest_reference_inventory(
    source_a2l_text, source_hex_or_srecord_lines,
    include_count_only=False,
)
# Review the layout, firmware identity and source labels before use.
# Set reviewed=True only for source records you actually accept.
sources = [{"segments": segments, "definitions": definitions}]
result = recognize_reference_library(target_segments, sources, mode="union")
```

The importer verifies EPK, byte order, mapped bounds, direct ordered layout
fields and finite values. It adds support for count-prefixed external axis
records and single-point axes. The raw count must agree with the declared
length. A matching declared payload/record size gives the
`size_corroborated` grade. Records without an available matching size
declaration can receive `count_corroborated_no_blob` only if all stored
axis counts match. They require explicit opt-in and must remain a separate
evaluation/training stratum. A present conflicting size is rejected.
The method assumes a supported packed layout; mixed/fixed axes, indirect
storage, arbitrary alignment and relative addressing are outside scope.
Technical byte checks are not expert functional review. Imported records
have reviewed=False. The older strict ingestion entry points are unchanged.

## 2. Local landmark alignment

```python
from ecu_map_core import align_linked_records

result = align_linked_records(
    source_segments, target_segments, reviewed_definitions,
    same_lineage=True,  # Only when independently established by the caller
)
```

Unique 32-byte landmarks are sampled in the source, then searched at every
byte offset in both images. Only globally unique occurrences are used.
The matcher partitions anchors by actual source/target segment pair.
For each record it tests up to three nearby left and right landmarks.
Identical complete brackets establish the record position. If the
bracket lengths or displacement differ, the exact record or progressively
expanded context must be unique inside both brackets. No source or target
address gaps are concatenated. Default search gap is 64 KiB on either
side. Distinct possible positions cause abstention. Each external axis is
located independently. The default requires informative patterns except
when the entire bracket is identical. The opt-in require_context=False
variant permits more repetitive locally unique patterns.

This version matches unchanged record bytes; it does not claim to
identify altered payloads. For changed payloads the earlier experimental
linked-transfer path remains separate.

## 3. Combine methods

`recognize_reference_library()` supports up to 16 distinct source
images with explicitly mapped segments and reviewed records:

| Mode | Output |
| --- | --- |
| templates | Globally unique complete record matches |
| landmarks | Local ordered-bracket matches |
| union | Exact typed-key union with both evidence types (default) |
| agreement | Keys supported by both methods |

All evidence is preserved, including source index, name alternatives,
and unresolved axes. Different names or conflicting axis metadata
are not silently resolved. An assigned name hypothesis requires a
single nonconflicting name with caller-attested same-lineage evidence.
Otherwise names are suggestions only. Agreement of methods is not
independent verification; both examine related bytes. Distinct images
are not necessarily independent software families.

An optional `hybrid` result annotates whether the typed key was already
accepted, rejected, unscored or not found by autonomous discovery. The
blind result is not modified. Models trained on the original population
must not be applied to this additional population as if it were the same.

Source count, anchor count, full template comparisons and local search
bytes have explicit limits. Budget failures raise rather than emitting
a partial success. Unmapped spans, ambiguous repetitions and missing
axes can prevent transfer. Axis locations, names, storage traversal,
function and scaling remain hypotheses.

## 4. Evaluation and model selection

Compare the four modes on identical source inventories and target sets.
Keep related firmware revisions in one group. For same-lineage transfer,
measure exact typed payload keys and the complete ordered axis key
(address, count, type, byte order) together with the original name.
For cross-lineage evaluation, report singleton name-alternative agreement
and abstentions, not assigned-name accuracy. Evaluate the two reference
grades separately and do not infer new autonomous coverage from assisted
results. Distinguish references absent from the known set from proven
false detections. Train any semantic classifier on separate groups and
exclude duplicate fingerprints/feature vectors; require meaningful
held-out performance before promotion.

No private firmware, references, addresses, fingerprints, model weights
or benchmark measurements are included. ECU Studio AI remains unchanged.

## Neighborhood transfer

`transfer_neighborhood_records(source_segments, target_segments, reviewed_inventory,
 same_lineage=True)` is an additional reference-assisted path. It searches
unique exact records and independent paired flanks, then tries a shared
displacement between the nearest exact, nonoverlapping neighboring records.
Changed payloads require a bounded typed numeric comparison; inline axis
changes must retain direction and non-axis prefix bytes. External axes are
located by a separate exact-neighborhood index. Gaps, ambiguous locations
and unlocated axes remain explicit. Inferred matches never seed further
inferences. Lineage is a caller attestation, not established by this search.
Work is bounded and results are unverified hypotheses. This module does
not change the blind candidate population or ship any reference data.

### Multiple reference sources

Pass the complete outputs of separate neighborhood transfers to
`fuse_neighborhood_transfers(target_segments, documents, min_sources=2)`.
The default requires at least one named source; increase the minimum when
multiple reviewed same-lineage sources are available. Distinct image digests
prevent duplicate votes but do not establish independent lineage. A conflicting
name, location, axis or storage order vetoes naming; there is no majority
override. Partial axes from different sources are never stitched into a new
complete layout. The result can be supplied as optional naming-fusion evidence.
