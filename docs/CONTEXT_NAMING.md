# Contextual function naming (v0.36 experiment)

The optional graph-context naming path supplements the v0.35 surface classifier.
It uses 56 decoded numerical features and 10 graph features: counts of users
sharing exact typed X/Y axis storage, nearby tables in the same mapped segment,
segment-qualified routine reuse, call-site count, presence of code evidence,
prelookup/record flags, and dimensionality. Absolute addresses, symbol names
and existing predicted labels are never numeric model inputs.

```python
from ecu_map_core import build_naming_context, fit_context_namer, name_context_candidates
graph = build_naming_context(segments, hybrid_result, code=descriptor_result)
# Select graph["rows"] with reviewed names and caller-defined lineage groups.
# Set reviewed=True, name and group on each selected training row.
model = fit_context_namer(reviewed_rows)
annotations = name_context_candidates(segments, hybrid_result, model, code=descriptor_result)
```

Graph construction only uses fully decoded packed layouts. Duplicate keys
are rejected, overlapping decoded payloads and same-address alternatives
are not named. Shared axis evidence uses address, count, datatype and byte
order, not coincident numerical values. Proximity is within a single actual
segment; unknown code or ambiguous pointer descriptors contribute no routine
reuse. Code results must match the mapped-image digest. This is a hypothesis
graph, not verified program semantics.

The portable model uses group-balanced prototypes in separate surface and
context views. Both must be in range; a decisive disagreement abstains.
Thresholds and equal view weights are experimental. Missing code is an
explicit feature, not proof of no code use. Train with matching coverage and
candidate-population configuration. Existing v0.35 naming and blind detection
are unchanged. No labels are propagated to neighboring candidates.

The synthetic benchmark builds actual mapped records with the same target
surface but different shared axes and code links, and compares v0.35 against
v0.36 on separate constructed lineage groups. Code descriptors in the
benchmark are generated metadata, not actual disassembly. No real ECU naming
accuracy, coverage or competitor performance is established. Use local reviewed
families and keep private inputs, labels, graph data and learned weights local.

## Training from reviewed A2L inventory and inline-only candidates

`recover_inline_layouts(segments, result, profiles=..., storage_order=...)`
returns a new candidate view with unique counted inline axis hypotheses.
It checks all supplied profiles and compatible byte orders, never crosses
mapped gaps, and preserves native observations and ambiguous alternatives.
The caller must establish the 2D storage order; the scanner alone cannot
prove row-major versus column-major. No profile-specific assumptions are
applied silently. Curves do not require a separate order decision.

`prepare_context_training(graph, reviewed_inventory, group="local-lineage")`
joins reviewed labels only after graph construction by exact typed key,
axis identity and storage order. It never uses reference names to construct
candidate populations or graph degrees. Missing/conflicting references
and mismatched layouts are skipped. The returned rows contain private data.

For combined surface/context and optional reference decisions, see [v0.37 fusion](FUNCTION_FUSION.md).
