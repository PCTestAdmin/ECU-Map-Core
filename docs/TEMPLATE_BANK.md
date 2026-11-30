# Reference template bank (v0.27)

Search original mapped firmware bytes for exact, distinctive full-record
templates taken from locally reviewed source definitions. Unlike the
bracketing-anchor transfer, this method does not require the surrounding
bytes to match or a consistent displacement across records.

An inline template includes the source record prefix (counts and stored
axes in a reviewed packed inline layout) plus its complete payload.
For headerless definitions, only a distinctive full payload is used.
The template must be 16–65536 bytes, contain at least eight different
byte values, and have a nontrivial eight-byte prefix. Every byte-aligned
occurrence is checked, including unaligned offsets. The complete sequence
must occur exactly once in the entire source image at its reviewed
record start and exactly once in the target image. Searches never join
unmapped gaps. Uniform or repetitive payloads may be excluded.

```python
from ecu_map_core.context_transfer import mapped_digest
from ecu_map_core import search_reference_bank

# source_segments and target_segments are (mapped_base, bytes) pairs.
# All record geometry and names below must come from reviewed local
# definitions matched to the SOURCE image, not the target.
definitions = {
    "address_kind": "mapped_addresses",
    "image_sha256": mapped_digest(source_segments),
    "candidates": reviewed_source_records,
}
sources = [{
    "segments": source_segments,
    "definitions": definitions,
    "same_lineage": True,  # Caller attestation; omit when unknown.
}]
result = search_reference_bank(target_segments, sources, hybrid=hybrid_result)
```

Each source record needs `record_start` (start of full inline record, or
payload address for headerless storage), `address` (payload), `shape`
(rows, columns), `datatype`, `byte_order`, `name`, `reviewed=True`
and `packed=True`. The caller is responsible for validating the complete
source layout and firmware identity. The digest binds the definitions to
the supplied mapped bytes; it does not authenticate their provenance.

`discover_named_templates()` searches one source. `search_reference_bank()`
merges up to 16 distinct source images by exact typed payload key and
records the source observations and possible names. A same-lineage
attestation permits a single nonconflicting name hypothesis. Without
that attestation, names remain alternatives, not assigned names. Counts
of distinct source images are not counts of independent ECU families.
Conflicting source names and truncated source inventories never receive
an assigned name. The optional hybrid result must be bound to the exact
target image; its accepted, rejected and unscored hypotheses remain
unchanged. New proposals are not added to autonomous detection metrics.

The comparison budget bounds full-template checks. Exceeding it raises
an error rather than emitting a partial success; record-count truncation
is explicit. The method is reference-assisted, not autonomous semantic
classification. A byte match does not establish a function, axis
assignment, physical scaling, unit or storage traversal. Changed records,
ambiguous duplicates and many external-axis constant payloads may be
missed. Validate names independently before using them.

Only implementation, synthetic tests and generic documentation belong
in Git. All real source firmware, definitions, bank content and private
benchmarks stay local. ECU Studio AI remains unchanged.
