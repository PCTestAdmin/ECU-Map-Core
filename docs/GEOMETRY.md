# Code-anchored payload geometry (experimental v0.9)

The existing inline layout API requires explicit count and axis records.
The new independent search supports headerless rectangular payload
hypotheses at resolved static reference targets.

    from ecu_map_core import CodeEvidence, GeometryConfig, search_anchored_geometry

    evidence = CodeEvidence(raw_binary, private_reference_document)
    result = search_anchored_geometry(raw_binary, evidence, GeometryConfig())

The search enumerates configurable row/column counts, datatypes and byte
orders within a mapped segment, measuring horizontal and vertical variation
and row-boundary contrast. Several interpretations may survive at the same
offset. The top results per anchor are reported; lower-ranked hypotheses
are omitted and counted in omitted_by_rank_limit. A target may point to the middle of a table, a scalar or
unrelated data. No exact dimensions are verified, no axes are linked,
and neither semantic labels nor scaling are inferred. Constant and
strictly repeated-row/column surfaces are not covered by this heuristic.
This search has its own result schema and is not part of analyze() yet.

The explicit attempt/anchor/decoded-cell budgets can truncate a scan. Score thresholds
and default shape limits are experimental, not independently calibrated.
Real-firmware precision, recall, runtime and correct boundaries must be
measured before using the scanner in a release.

## Architectural reference

Reviewed ECU Studio AI at commit
0df29ee6360f2efdfd195a058966ae7586e4c29c:
- core/structure_scan.py: row pitch, structural and code anchors
- core/axis_refs.py: stored axis identity and conflicting interpretations
- core/fusion.py: evidence layers and explicit conflicts
- core/name_transfer.py: version alignment and independent confirmation
- core/tricore_flow.py: bounded code dataflow
- recognition/safe_classifier.py: lineage-aware release gates

Source: https://github.com/PCTestAdmin/ECU-Studio-AI/tree/0df29ee6360f2efdfd195a058966ae7586e4c29c

The implementation here is newly written using the architectural ideas,
not a port or import of those modules. It does not reproduce the native
TriCore/C16x decoders or the full row-pitch scanner. ECU Studio AI is GPL-3.0;
review applicable licensing before commercial distribution. No source
firmware, datasets or bundled weights from either project are included.
