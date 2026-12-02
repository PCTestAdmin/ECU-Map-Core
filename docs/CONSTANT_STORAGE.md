# Constant storage evidence (v0.24)

An optional blind scanner inventories maximal repeated integer-cell
runs (1, 2, or 4 bytes, all alignment phases), with observed transitions
on both ends, excluding all-ones erase fill. All-zero data is not
automatically excluded. This discovers headerless constant payload
hypotheses but does not recover external axes. Neighboring equal
payloads may merge; exact transitions can also be unrelated to maps.

    from ecu_map_core.constant_blocks import scan_constant_blocks
    from ecu_map_core.ranking import fit_ranker
    from ecu_map_core import recognize_constant_blocks, constant_block_evidence

    keys, x, diag = scan_constant_blocks(raw_segment)
    # Train locally: labels compare offset, cell count and cell width
    # against separately reviewed reference intervals, not names.
    model = fit_ranker(x, reviewed_labels, constant_blocks=True)
    blocks = recognize_constant_blocks(raw_segment, model, threshold=.9)
    evidence = constant_block_evidence(segments, hybrid_result, model, threshold=.9)

Schema 4 uses 32 numeric features and 120 trees. Features include
alignment, cell size, count, boundary contrast and local numeric
context. No absolute addresses, reference names, target axes or
family identifiers are supplied to the model. Scores are uncalibrated.
Training and inference reuse the portable numeric tree implementation.

Each interval holds possible shapes (curves of 4–32 points, or
rectangles with both axes 2–32, up to 1024 cells), signed/unsigned
integer types and byte-order alternatives. No single geometry, axis,
float interpretation, name, or unit is asserted. Count alternatives
separately from intervals; do not equate a matching interval with a
fully decoded map. Same-interval agreement with existing hybrid
candidates is attached as evidence, not used to overwrite that list.
Existing original Studio and independent recognition are unchanged.

The scanner limits segments to 16 MiB, caps the inventory, marks
truncation and rejects incomplete populations for learned ranking.
Use original mapped segments, never filled gaps. Evaluate grouped
firmware splits and exact-feature-overlap sensitivity separately.
Report interval agreement, typed alternatives and external-payload
coverage independently. Incomplete references make nonmatches
unconfirmed rather than proven non-maps. No private training data,
benchmark numbers or model parameters are published.
