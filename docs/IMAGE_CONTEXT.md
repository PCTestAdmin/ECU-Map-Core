# Architecture and image-region evidence (v0.14)

The independent scanner now has a conservative signature-based image
inspection step. It checks multiple signs for C16x, TriCore, ARM Cortex-M
and AVR, and returns unknown when they are insufficient or contradictory.
No CPU probability, automatic base address or ECU family name is claimed.
Architecture hypotheses alone do not launch a disassembler or prove that
an image contains executable code. The current TriCore check requires
adjacent address-formation patterns and may abstain on valid code.

The region inspector labels coarse blocks as data-like, mixed or uniform.
It evaluates numerical variation in byte and 16-bit interpretations and
separately records spans of erased/zero bytes and adjacent NUL-terminated
text-like strings. These are heuristics, not verified non-table regions.
It does not identify pointer tables or a verified calibration window.

    from ecu_map_core import analyze_full, detect_architecture, inspect_regions
    context = detect_architecture(raw_binary)
    regions = inspect_regions(raw_binary)
    result = analyze_full(raw_binary, include_context=True)

The optional context step annotates each typed hypothesis with region
coverage. The default retains all candidates. With
suppress_pattern_only=True, only surface-only hypotheses almost entirely
covered by text/padding hints are moved into suppressed_candidates; all
original observations remain auditable. Structural or code-backed
observations are never suppressed by this filter. No measured improvement
in ECU precision is claimed. Independent real-firmware measurements
must determine when filtering is beneficial.

The public test suite uses synthetic vectors, instruction patterns,
text, numeric ramps and padding. No original firmware, image digests,
reference records or trained weights are committed.

Reference architecture comparison: ECU Studio AI main commit
0df29ee6360f2efdfd195a058966ae7586e4c29c, core/architecture.py,
core/data_regions.py and core/region_classes.py. The SDK implementation
is independent and is not a complete port or measured equivalent.
