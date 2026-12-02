# Linked reference recognition (v0.28)

The optional linked-transfer API combines globally unique contextual
templates with bracketing anchors to locate the payload and its axes in
a related mapped firmware image. Unlike a single relocation offset,
external axis locations are resolved independently of the payload.
The autonomous hybrid pipeline is unchanged.

```python
from ecu_map_core import transfer_linked_records
from ecu_map_core.context_transfer import mapped_digest

definitions = {
    "address_kind": "mapped_addresses",
    "image_sha256": mapped_digest(source_segments),
    "candidates": reviewed_source_records,
}
result = transfer_linked_records(
    source_segments, target_segments, definitions,
    same_lineage=True,
)
```

Source records must contain the reviewed `record_start`, payload `address`,
`shape` (rows, columns), `datatype`, `byte_order`, `name`, `reviewed=True`,
`packed=True` and an `axes` array ordered X then Y. Each axis supplies its
stored-value address, count, datatype and byte order. For an inline
record, the reviewed axes must be wholly inside its prefix. For a
headerless record, set record_start equal to its payload address.
Only packed inline or separate-axis layouts are supported. Mixed layouts
and arbitrary strides are outside this method. The caller must attest
the same software lineage and check the source definition and image
identity. A digest is not independent proof of source metadata.

The algorithm indexes unique exact templates, optionally expanded by
16, 32, 64 or 128 bytes on each side. It also checks globally unique
32-byte anchors sampled at 32-byte intervals in the source, including
unaligned target occurrences. The closest bracketing anchors must imply
the same displacement. Default maximum anchor gap on either side is
4096 bytes; up to 16384 is an exploratory broader search. An unchanged
inline prefix is mandatory. A changed payload requires matching unique
paired contexts or unchanged surroundings within the anchor bracket,
and every associated axis must be located. External axis bytes must
match exactly, with an unambiguous contextual or anchor location.
All reads stay inside original mapped segments. No missing bytes are
reconstructed.

Output retains source provenance, target payload geometry, name
alternatives, and axis location hypotheses. `all_axes_located` indicates
a complete set of byte-supported locations, not independently verified
target axis usage. Missing axes have null addresses. Conflicting
locations are rejected; conflicting source names or axis links withhold
a name and complete-axis status. Exact-key duplicates are retained for
review. Identical mapped source/target images are rejected. Limits on
templates, comparisons, anchor samples and source records are explicit.
The algorithm fails closed on exceeded comparison limits.

The output is reference-assisted, not blind or certified function
recognition. No unit, physical scaling, storage traversal or function
is established by a byte match. Modified axis values, changed layouts,
unrelated software and ambiguous copies can defeat this method.
The changed-payload path has synthetic regression coverage; real-data
benefit must be measured separately. Evaluation should compare the
typed payload key, original name, and all ordered axis storage keys
(address, count, datatype, byte order) against held-out target references.
Do not equate complete axis storage agreement with verified ECU code
use. Do not mix these results with autonomous coverage statistics.

All private firmware, definitions, template contents and measurements
remain outside Git. Only generic implementation and synthetic tests
are published. ECU Studio AI is unchanged.
