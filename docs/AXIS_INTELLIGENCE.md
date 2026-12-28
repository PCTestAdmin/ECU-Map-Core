# External axis co-reference hypotheses (experimental v0.11)

The new module associates potential external count-prefixed axis records
with existing typed payload hypotheses. It is inspired by ECU Studio AI's
separation of stored axis objects, references and equal-valued copies,
without copying its implementation.

    from ecu_map_core import AxisProfile, link_axes
    axes = link_axes(raw_binary, evidence, combined,
                     profiles=[AxisProfile("uint16","uint16","little")])

The input is the output of fuse_candidates and a CodeEvidence object for
the identical raw image. For each payload start, the scanner considers
targets referenced by the same imported static function. It tests the
expected point count, mapped storage bounds, finite values and nonconstant
monotonicity (including equal neighboring points). It accepts configurable
count/value widths and byte order. Axis objects are grouped by storage
header offset and conflicting type/length interpretations retained.
Equal values at different addresses are not merged.

Only references with known function identities can contribute. The current
in-process TriCore address-pair scanner has no function identities, so it
cannot provide this evidence by itself. A reviewed static reference export
with function boundaries is needed. Even a same-function reference can
point to unrelated data. This is not verified lookup argument recovery,
and no axis is automatically chosen. Square tables remain orientation
ambiguous; two hypotheses may even overlap. Fixed/computed axes, pointer
chains, padding, mixed endian records and physical signal names are not
inferred.

Budgets bound map count and profile checks. Options beyond the configured
per-axis maximum are counted; no uniqueness inference is made. Input
truncation and rank omissions are propagated. All results are private.
No real firmware, model weights or private reference data are published.

## Validation

Synthetic tests check shared storage, equal-valued copies, square-table
ambiguity, missing function evidence, bounds, digest mismatch and resource
limits. Real-ECU axis association precision and recall remain unmeasured.

## Direct value pointers and headerless external axes (v0.46)

`recover_external_axes(raw, evidence, fused, profiles=...)` extends the
co-reference search with mixed count/value byte order, explicitly selected
padding, and references to either count headers or axis values. Use
`ExternalAxisProfile("uint16", "little", "uint8", "not_applicable", 1)`
for an example counted profile, or `ExternalAxisProfile("uint16", "little")`
for headerless vectors. The latter must fit a supplied digest-bound extent
or end at the next static reference target within the same mapped segment.
The next-target constraint is weak; it is not an allocation boundary proof.

The API retains typed storage identities, merged header/value pointer evidence,
shared users and every disjoint X/Y assignment supported by a common static
function. Square tables retain both orientations. Exact payload starts in the
input are excluded as axis pointers (a conservative choice when the payload
population is noisy). It reports incomplete evidence explicitly and never
verifies axes, storage order or function names. It is not a disassembler or
automatic payload discovery; existing image-bound CodeEvidence with function
identities and payload geometry hypotheses are prerequisites. No prior ECU
reference or target A2L is used. Work/output budget violations raise rather than
silently dropping alternatives. Synthetic tests cover direct pointers,
headerless extents, shared axes, square ambiguity and sparse mappings.

### Sparse mapped firmware

`recover_mapped_external_axes(segments, result, code_document, profiles=...)`
accepts mapped candidate results and static references in CPU addresses.
The code document uses schema_version 1, address_kind mapped_addresses,
image_sha256 (the mapped image digest), architecture, references (source,
target, kind, function), and an explicit complete flag. Optional extents
use the same mapped digest and half-open mapped spans. No evidence is
fabricated when the export lacks function identities. Internal compact
storage preserves mapping boundaries; output addresses are CPU addresses,
not compact file offsets. The default profile set also includes signed-byte
vectors. Graph expansion and numeric comparisons have explicit budgets.

## Consensus inside ambiguous headerless chains

`recover_headerless_chains` reports `record_consensus` on each viable record
and `consensus_records` per complete chain. Every complete path uses exactly
one edge per payload anchor. Once dead ends have been removed, a layer with
one remaining edge must occur in every complete path, even if other layers
have conflicting geometry or datatype interpretations.

`consensus_candidates` is the subset of `ambiguous` with this property;
`candidates` still contains only records from fully unique chains. Do not
concatenate the three lists as independent discoveries. Incomplete chains
produce no consensus. No new input evidence, name or physical-unit verification
is implied, and the result remains conditional on the supplied catalog,
boundaries and digest-bound payload anchors. The extra pass is linear in
viable graph edges and does not enumerate full paths. Synthetic regression
coverage includes a unique curve followed by a signed/unsigned ambiguous map,
fully ambiguous chains, unique chains and incomplete paths.

## Partial headerless chain recovery (experimental v0.51, opt-in)

`recover_partial_headerless_chains(segments, boundaries, catalog, payload_anchors)`
extends the strict chain solver when independent code or other address
observations omit some payload starts. Supply the same mapped-image digest,
occupied spans and original reviewed catalog as the strict solver.

- Each bounded gap needs at least one independently observed payload anchor.
  All supplied anchors inside that gap must be used exactly once, in order.
- By default one missing anchor per gap may be inferred; explicitly set
  `max_missing_anchors=2` through 4 to broaden the search.
- By default inferred records use only previously observed typed catalog shapes and
  monotone axes; records with actual anchors may use novel dimensions.
- The complete gap must be tiled without padding or overlapping records.
  Every alternative within these constraints is retained in `ambiguous`
  when more than one complete path exists; no incomplete path is promoted.
- `inferred_anchor` and `payload_anchor_matched` distinguish guessed payload
  starts from observed ones. Both are still unverified hypotheses.
  `chains` reports saturated path counts and distinct record alternatives.
  Inferred alternatives are counted, not a measured recognition rate.

Graph states are (next record start, consumed anchor count, inferred count).
Forward reachability and a reverse dynamic-programming pass avoid enumerating
complete paths. Limits bound geometry attempts, cells, edges and states;
exhaustion raises instead of returning a misleading partial result. The gap,
record-count and missing-anchor limits constrain the search domain, not the
true number of calibration records. The solver cannot resolve a wholly
unanchored gap, unknown padding or false anchors.
No function names, axes, physical units or storage order are verified.

Use `recognize_unified(..., partial_chain_options={"max_missing_anchors": 1})`
to opt in to this solver in the unified SDK. Without that keyword, the original
strict headerless chain behavior is unchanged. The unified stage records the
number of inferred candidates and ambiguous inferred alternatives separately.
Tests use generated bytes only; validation on held-out firmware is required
before claiming an accuracy improvement.

The mixed-width synthetic matrix checks seven gaps with a deliberately withheld
anchor: strict chain recovery accepts 0/24 exact records, while partial recovery
accepts 24/24, including all seven unanchored records. These fixtures were
constructed for the supported layout hypotheses; they are not a blind or
real-firmware precision estimate. Conflicting datatype and record-count
interpretations remain in review.

### Adaptive dimensions for one missing anchor

Pass `partial_chain_options={"adaptive_shapes": True}` to `recognize_unified`
with boundaries, catalog and anchors, or set `adaptive_shapes=True` directly
on the partial solver. Keep `max_missing_anchors=1`. The catalog still defines
axis and payload types, byte orders and axis count. The solver tries new
dimensions within the configured axis limits. A final missing record must
fit the remaining bytes exactly. Earlier records must leave space for the
next anchored record's axes and allow a complete tiling. Wider searches
can reveal new competitors or exhaust the geometry budget.

In 21 generated cases (seven novel shapes at three positions), 18 withheld
maps were uniquely reconstructed. In three cases both 4x4 and 2x7 fit,
so the entire chain remained ambiguous. The baseline uses only reviewed
shapes at missing anchors and recovered none of those 21 withheld maps.
These cases measure behavior on generated layouts only.
