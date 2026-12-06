# Family-aware recognition and direct code evidence (v0.30)

The optional extension combines three techniques: content-based reference
routing, source-trained family layouts, and original pre-fusion code
descriptors. The default blind hybrid and its trained ranking schemas
remain unchanged. No competitor implementation is copied.

```python
from ecu_map_core import recognize_hybrid, recognize_family_evidence
from ecu_map_core import ingest_reference_inventory

source_segments, definitions = ingest_reference_inventory(
    source_a2l_text, source_firmware_lines,
)
# Review each source record before setting reviewed=True.
sources = [{"segments": source_segments, "definitions": definitions}]
hybrid = recognize_hybrid(target_segments)
evidence = recognize_family_evidence(
    target_segments, sources, hybrid=hybrid,
)
```

Source definitions must be matched to their original firmware and reviewed
by the caller. The target needs no definitions. The inventory includes
relative count-field metadata for the supported packed inline layouts.
Keep count-only reference evidence separately from size-corroborated
records. No private source images, names, profiles or metrics belong in Git.

## Firmware routing

`rank_reference_sources()` builds a private set of sampled, informative
32-byte content shingles at every byte alignment. It compares sampled-set
Jaccard similarity, not absolute address or firmware size. The exploratory
defaults are a minimum similarity of 0.05 and 16 shared tokens; these are
not calibrated lineage probabilities. Up to 16 distinct source images are
supported. The top eligible source is selected or the stage abstains.
Similarity never grants same_lineage attestation. Identical mapped images
and duplicate source images are rejected. Sketches and source data remain
local. Sparse segments are not concatenated across holes.

## Family layouts

`fit_family_profiles()` derives bounded patterns of relative count
fields and first/last axis values from reviewed inline source records.
No payload values, original names or absolute addresses are used in
the model. The relative layout, shape, types and observed axis direction
are retained. `scan_family_profiles()` scans at all byte alignments and
requires matching count/edge patterns, monotone (or source-supported
flat) axes, mapped bounds and finite payload values. It can therefore
propose records with different interior axis values or different
payloads. It does not infer a function name. Learned profiles remain
private and can contain proprietary axis values.

`discover_family_templates()` keeps all informative inline prefix
occurrences, including repeated complete records. Repeated exact full
records provide geometry evidence; they do not prove which occurrence
has which name. Unique source and target complete records may suggest
a name if same_lineage=True is explicitly attested. Conflicting name
or axis alternatives are retained. The speculative changed-payload
naming experiment is deliberately not included. Prefix-only proposals
are exploratory and excluded by default from the combined evidence.

## Direct code evidence

`recognize_code_descriptors()` uses the pinned, actual ECU Studio AI
TriCore call-descriptor and cell-width functions directly, before
the later surface/overlap fusion. It retains callee, call-site, axis
storage and width provenance. Unknown integer signedness produces
separate typed alternatives rather than a guessed sign; unresolved
widths stay separate. Architecture gates remain active. This path
currently does not add a C16x/SH-2 decoder. Optional FF-filled
diagnostic mapping is capped, and returned payload/axis spans must
lie in original segments. It may rerun the upstream descriptor
analysis when used after hybrid recognition. Upstream search limits
still apply; exhaustive extraction is not claimed.

## Review and evaluation

The combined `recognize_family_evidence()` API retains separate
observations for the three evidence paths and annotates the existing
hybrid selection status. It never silently accepts new hypotheses,
changes the original candidate list or applies old ranker scores to
a different candidate population. Both code-only and reference-assisted
metrics must be reported separately. Use the same candidate-key and
reference-grade definitions when comparing methods. Count structural
keys, source-assisted names and axis links independently; do not
interpret exact typed storage matches as verified functions. Validate
routing and profile generalization on independent families and report
abstentions, limits and competing hypotheses. The comparison and scan
budgets fail closed.

This research feature is not a production map decoder. No name, scaling
or external-axis correctness is claimed for arbitrary unseen software.
No direct accuracy comparison to commercial competitors has been run.
ECU Studio AI is unchanged; its GPL-3.0-only licensing obligations remain
relevant. No private firmware, references, model parameters, sketches or
measurements are published.

## Reviewed geometry catalog

`fit_layout_catalog(segments, reviewed_inventory, alignment=2)` learns counted
inline geometries and axis directions from digest-bound reviewed source bytes.
Unlike edge profiles it does not store axis endpoints or payload values. It
retains count types, padding, axis types, directions, supported exact shapes
and relative alignment residues. `scan_layout_catalog(target_segments, model)`
searches each distinct count header once per segment, validates candidate
axes and finite payloads, and returns separate reference-assisted layout
hypotheses. Pass `use_alignment=False` if alignment is not independently
established. Unknown geometries are outside the learned catalog; no names or
storage order are assigned. Source-derived catalogs still belong in private
storage. Work and output limits are explicit. Tests are generated only.

Catalog scanning batches header hits and typed axis checks with NumPy. Both
`use_alignment=False` and `use_direction=False` expose more permissive modes.
Constant payloads are allowed; no function is inferred from a constant value.

## Flexible geometry and bounded monotone prefilter (v0.42)

`expand_layout_catalog(model, axis_sizes=[2, 4, 8, 16], structural_variants=True)`
forms a separate expanded catalog using observed layout templates and caller
selected axis lengths. Observed sizes are retained. Inferred profiles have
zero reviewed support and cannot serve as new training observations. Count
width and padding variants are optional, not inferred physical truth. Keep
the original catalog for a narrow-stage search. The catalog limit fails
explicitly rather than silently truncating. No private catalog is shipped.

The scanner caches finite ascending, descending and flat run lengths per
byte residue, datatype and byte order. It retains the original direct
check as a bounded-memory fallback (`max_prefilter_bytes=0` forces it).
The limit covers retained arrays, not transient NumPy working allocations.
Both paths have the same candidate semantics and cell budget. Tests compare
outputs on generated data, including nonfinite floats and both endiannesses.

## Staged candidate selection

Use the narrow reviewed catalog and expanded catalog as separate search
populations. `layout_population_features(segments, result)` computes a new
14-column context-only feature schema (including an ambiguity indicator)
within real segments, not across address gaps. Fit a compatible local model
on reviewed, separate source data; existing ranker weights do not match this
new schema. No model is included.

```python
from ecu_map_core import expand_layout_catalog, scan_layout_catalog, rank_staged_candidates

narrow = scan_layout_catalog(segments, catalog)
broad = scan_layout_catalog(segments, expand_layout_catalog(catalog, axis_sizes=[4, 8, 16]))
# Supply locally computed scores aligned with each result's candidates.
selected = rank_staged_candidates(segments, narrow, broad, narrow_scores, broad_scores,
                                  budget=2000, novel_fraction=0.1, overlap_penalty=0.5)
```

Scores are finite in [0,1] but are not calibrated probabilities. Selection
compares raw scores within each stage only, deduplicates exact typed keys,
reserves a novel quota and fills unused slots. A soft overlap penalty reduces
competition for already covered payload bytes; it does not prove a candidate
invalid. Competing layouts remain in the original result, accessible through
stage and source_index. No function or storage order is assigned. Adaptive
quota calibration remains experimental and is not enabled automatically.

## Headerless gap recovery

`recover_headerless_gaps(segments, boundaries, catalog)` uses the original
reviewed typed layout catalog as relative storage templates, not a target
A2L or stored axis values. Boundaries are a digest-bound document with
`address_kind="mapped_addresses"`, `image_sha256` and `spans` (half-open
occupied mapped address intervals). Only gaps between spans inside one
segment are considered. For a curve the exact gap length must equal
`nx * (x_width + z_width)`; for a map it must equal
`nx*x_width + ny*y_width + nx*ny*z_width`. Axis dimensions may be unseen in
the catalog. Monotonic finite axes and finite payloads are required; flat
axes are opt-in. Optional `payload_starts` restricts the result to independently
obtained payload addresses. No code evidence is synthesized by this API.

The result preserves every competing interpretation in `ambiguous` and
only uniquely fitting interpretations in `candidates`. Neither is verified.
No external axes, padding, fixed axes or storage order are inferred. Multiple
records inside a gap are outside the method's scope. Original boundary
quality controls applicability; gaps between wrong seeds can produce wrong
hypotheses. Work and output limits raise explicitly. Generated tests compare
against counted gap recovery, cover new shapes, competing signedness, sparse
segments and budget failures. Keep all source-derived catalogs and results local.

## Multi-record headerless reconstruction (v0.47)

`recover_headerless_chains(segments, boundaries, catalog, payload_anchors)`
extends single-record gap recovery to adjacent headerless records. The
payload anchor document has `address_kind="mapped_addresses"`,
`image_sha256` and an `addresses` list of independently obtained payload
starts. Every anchor in a gap must be used exactly once. The solver derives
dimensions from the distance between the preceding record end and the
next payload anchor, validates axes and finite payloads, and builds an
acyclic graph of possible record boundaries. Backward reachability removes
edges that cannot complete a full tiling. Path counts saturate at two;
ambiguous chains remain compact graphs, not exponentially many paths.

No padding, omitted or extra records, external axes or storage order are
inferred. Missing/incorrect anchors can prevent a complete chain; unique
chains are still hypotheses, not proof. Only original reviewed catalogs
are accepted. All limits fail explicitly, and gaps never span unmapped
bytes. Generated tests compare against the original single-gap method and
check conflicting interpretations, invalid axes, missing anchors and budgets.

## Local staged layout ranker (v0.47)

`layout_rank_features` combines the existing 38 payload features with 14
segment-qualified layout-context features in a separate schema 10 (52 columns).
`prepare_layout_training` labels exact typed keys from reviewed digest-bound
references. `fit_layout_ranker(folds, stage="narrow")` trains a bounded
portable numeric gradient-boosted model using training-only hard-nonmatch
sampling. Folds carry segments, complete scan result, definitions and group.
Train another model with `stage="expanded"` on the corresponding expanded
populations. Group separation and catalog provenance remain caller duties.
Do not use the target image or its reference labels for training or catalog
construction. No fitted model is shipped.

`recognize_ranked_layouts(segments, catalog, narrow_model, expanded_model,
axis_sizes=[5,8,16], selection_options={"budget":2000})` executes both scans,
scores them independently and uses staged overlap-aware ordering. The original
populations and scores remain in the returned document. This API makes no
calibration or correctness claim; it is a bounded review queue. Inference
uses NumPy only. Keep all fitted models, source catalogs and results private.
