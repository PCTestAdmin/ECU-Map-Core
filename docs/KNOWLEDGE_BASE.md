# Local calibration knowledge base (v0.38 experiment)

The optional SQLite store keeps reviewed decoded tables, typed key, raw axes
and graph context, source image digest, reviewer and reference identifier
locally. It stores no full firmware image and makes no network requests.
The caller supplies a consistent lineage group for related images and a
profile identifier for the exact discovery/context configuration. Use the
same profile only when those settings and code coverage are comparable.

```python
from ecu_map_core import KnowledgeBase, recognize_function_names
with KnowledgeBase("private/knowledge.sqlite3", create=True) as kb:
    audit = kb.ingest_reviewed(segments, hybrid_result, reviewed_inventory,
                               group="local-lineage-A", profile="hybrid-v1",
                               reviewer="local-reviewer", reference_id="local-a2l",
                               code=descriptor_result)
    bundle = kb.train_models(profile="hybrid-v1", exclude_groups=["holdout-lineage"])
    print(kb.stats(profile="hybrid-v1"))
out = recognize_function_names(segments, hybrid_result,
                               bundle["surface_model"], bundle["context_model"],
                               code=descriptor_result)
```

Create the private parent directory first. Ingestion reconstructs the graph
from mapped bytes and joins only explicitly reviewed, packed reference
layouts with exact typed keys, axis identities and storage order. A caller
must independently review names and identity; the digest is not a signature.
Identical imports are idempotent; conflicting existing observations or image
lineages roll back the transaction. Revocation is explicit and retained for
audit; revoked rows cannot silently be reimported. No automatic self-training
from model predictions. Use a new reviewed source/profile or a future
explicit revision API to correct an existing revoked record.

The logical fingerprint normalizes row/column storage and signed zero.
Exact surfaces with conflicting reviewed labels are excluded from training;
identical surfaces count once, even across groups. This is intentionally
conservative: valid identical shapes with different functions may be lost.
The exact lookup requires caller-attested lineage and no conflicting labels
for a name hypothesis; cross-lineage matches are alternatives only.
Training returns portable paired models with the same supported vocabulary,
a data snapshot digest, group list and deduplication audit. No models are
automatically saved or promoted. The snapshot is an audit identifier, not
a digital signature. Repeated training uses decoded records, not original
firmware/reference files. No claim of online/incremental model fitting.

Use only trusted local database files. A new file has restrictive POSIX
permissions where supported; Windows ACLs are the caller's responsibility.
The database is not encrypted, and revocation does not erase stored bytes.
Keep the database and backups, SQLite journals, exports and model bundles
outside version control. The schema version is checked; unsupported files
are refused. This implementation has no schema migration or remote sync.

The synthetic persistence test imports 32 generated reviewed examples,
reopens the database, verifies deterministic model generation and evaluates
24 held-out synthetic cases. No real ECU firmware or reference labels are
included. Independently reviewed real ECU lineages remain necessary.

## Database-backed holdout evaluation

`kb.evaluate_holdout(profile="hybrid-v1", test_groups=["holdout-lineage"])`
reads a bounded single stored population, trains only on the other groups,
and compares surface, context and blind fusion. It excludes logical surface
and either-view numeric feature duplicates across the split, including rows
not ultimately used by training, and excludes conflicting test features.
Reports include the training snapshot, actual held-out groups, accepted
correct/wrong names, unknowns, unseen names and exclusion counts. This checks
caller-defined groups, not automatically inferred ECU ancestry. Do not select
groups or repeatedly tune thresholds based on the same final test set.
The synthetic database regression adds 12 held-out examples and an exact
relocated training duplicate; the duplicate must not contribute to accuracy.

## Adaptive retrieval (v0.39)

```python
index = kb.similarity_index(profile="hybrid-v1", exclude_groups=["holdout-lineage"])
match = index.search(decoded_example, group="local-lineage-A")
related = index.rank_images(segments, hybrid_result)
annotations = index.scan(segments, hybrid_result, group="local-lineage-A")
from ecu_map_core import prioritize_review
queue = prioritize_review(annotations, fused_naming_result)
```

The snapshot resamples logical surfaces onto a common 16-point grid in
normalized actual axis coordinates. Axis magnitude/spacing, value magnitude,
gradient and peak errors constrain retrieval. Same datatype, dimensionality,
axis direction and at most a factor-two dimension change are required;
constant surfaces only match exactly. Thresholds are experimental, not
calibrated probabilities. All eligible competing names are considered before
truncating displayed alternatives; repeated entries never outvote a conflict.
A name remains a hypothesis and requires caller-attested matching lineage.
Related-image ranking uses mutually unique distinct surface matches and
never establishes lineage by itself. Search is exhaustive within bounded
snapshots, not an ANN index. Rebuild after ingest or revocation; old snapshots
retain old data and must not be used as current evidence. The review queue
prioritizes disagreement, ambiguity, unknowns and layout issues; it never
creates reviewed records. Review and ingest explicitly using the existing API.
The synthetic resize/drift matrix compares exact lookup and adaptive search;
no real ECU recognition rate or manufacturer identity is established.

## v0.40: vectorized retrieval and native-knot validation

The default search evaluates the same coarse metric in bounded NumPy blocks,
partitioned by datatype and axis direction. No approximate nearest-neighbor
filter can hide a competing label. The scalar implementation remains available
with `engine="scalar"` for parity testing. The final accepted winner and its
same-lineage corroborating match must also pass bidirectional interpolation at
original knots. This catches local changes hidden by the 16-point grid;
`native_guard=False` is a comparison-only option. A failed guard abstains,
never promotes the runner-up. Related-image ranking also checks native detail.

`index.discover_axis_anchors(segments, group="local-lineage-A", storage_order="ROW_DIR")`
searches exact complete typed contiguous axes from reviewed stored layouts,
then checks a changed payload at the following address. It requires no count
header, original source firmware or prior blind candidate. Only unchanged
axis vectors and geometry are eligible; 2D storage order must be independently
established. Weak anchors, external axes, duplicate locations, name conflicts,
large payload changes and mapped gaps cannot provide a named result. Outputs
are reference-assisted hypotheses, separate from blind discovery. All work is
bounded; no real ECU benchmark is claimed.

The anchor result is accepted as optional reference evidence by the v0.37+ fusion API; it never becomes a blind candidate automatically. Use `python tools/profile_knowledge_search.py` to compare scalar and batched retrieval with identical query decisions and ranked alternatives.

## v0.50: scale-independent Map DNA review

`map_dna(example)` generates a normalized structural descriptor with
8- and 16-point surfaces sampled in actual normalized axis coordinates,
axis-spacing profiles and direction. `compare_map_dna(a,b)` compares
axis spacing, surface, gradients and bidirectional native-knot residuals.
Positive affine value and axis rescalings are intentionally ignored;
different storage types and bounded dimension changes can be compared.
Constant surfaces and incompatible axis directions are not eligible.

`index.search_shape(example)` searches the reviewed local snapshot, across
lineages and storage types, and reports alternatives, competing-name margin
and unknown/ambiguous status. This is a separate weaker review view, not a
replacement for magnitude-aware search. It **never assigns a function
name**, even when a shape is unique. It does not infer a physical conversion
or unit. All work is bounded and source-derived descriptors stay private.
