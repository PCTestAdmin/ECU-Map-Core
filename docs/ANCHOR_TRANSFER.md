# Anchored reference transfer (v0.23)

Optional local reference-assisted reuse for explicitly related software
revisions. It does not replace or improve the blind recognition stage.
Source definitions must be bound to the exact mapped image and reviewed
by the caller. The target receives no definition metadata.

    from ecu_map_core.anchor_transfer import transfer_anchored_records, compare_anchor_hypotheses
    transfer = transfer_anchored_records(source_segments, target_segments,
        reviewed_definitions, same_lineage=True)
    assisted = compare_anchor_hypotheses(blind_hybrid_result, transfer)

Source and target are (base_address, bytes) segments. The input definition
document has address_kind="mapped_addresses", image_sha256=mapped_digest(source_segments),
and candidates containing address, shape, datatype, byte_order, name,
reviewed=True and packed=True. One source map's shape and type are reused,
not inferred from target geometry. No storage order, physical units, scaling
or target axis locations are validated or transferred.

The implementation samples source anchors, then checks uniqueness of the
full anchor in both mapped images (including unaligned occurrences).
The nearest left and right anchors outside a source payload must imply
identical address displacement; both brackets must fit in real contiguous
segments, and the payload itself must be unchanged. Default anchor stride
and width are 32 bytes, and the default maximum gap on each side is 4096
bytes. Larger gaps up to 16384 are exploratory and can cause more wrong
transfers. Anchor and prefix-hit limits fail closed; record limits are
reported. The method cannot resolve changed payloads, unrelated software,
or repetitive ambiguous regions. It is not a proof of functional identity.

The comparison API annotates reference proposals with blind status
(candidates, rejected, unscored, not_detected). It does not overwrite
the blind output or its ranker. Keep reference-assisted and autonomous
metrics separate, and do not combine claims of geometry and name agreement
with claims of complete axis reconstruction. A union of raw candidates
is not a validated output list. Evaluate thresholds/gaps on separate
lineages before production use.

No private firmware, reference records, model weights or benchmark
results are stored in this repository. ECU Studio AI remains unchanged.
