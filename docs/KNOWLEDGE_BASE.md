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
