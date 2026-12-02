# Vectorized inline discovery (v0.17)

The optional NumPy scanner enumerates dimension-header hypotheses over
the complete supplied raw segment without A2L, names, model weights or
code references. It returns a set of typed payload keys, not a final
map list. A key is (payload file offset, rows, columns, datatype, endian).
The original seven profiles are available for regression comparison.
The expanded 31-profile catalog includes generic mixed-width integer
records and optional explicit header padding. Both endian interpretations
are considered; one-byte payload endian is normalized to not_applicable.
Defaults require 4–32 points per axis, strict increasing axes and a
nonconstant finite payload. Options permit descending axes and constant
payloads. Offsets are not restricted to aligned words by default.

    from ecu_map_core.fast_scan import scan_inline_keys, EXTENDED_PROFILES
    keys, diagnostics = scan_inline_keys(raw_bytes, profiles=EXTENDED_PROFILES)

The implementation filters dimension bounds before computing offsets,
uses unaligned strided views and bounds batches. Check and unique-key
limits are explicit; a truncated result is not a full scan. A broad
enumeration can generate very many false hypotheses. This is not a
replacement for ranked, code-backed or semantically validated detection.
It does not resolve matrix storage order, axis identities, names, or
physical scaling, and external-axis payloads are outside its intended
scope. This separate API does not replace analyze_full.

## Local validation protocol

For an authorized reference pair, check firmware identity and extract
only independently supported direct records with valid storage sizes.
Normalize each reference into a distinct typed payload key. For an
inline record whose payload is last, derive its actual payload start;
do not confuse the header address with the payload address. Preserve
sparse image segments and translate local file offsets to their mapped
addresses before matching. Compare row and column counts as declared;
this benchmark does not verify traversal order or axis values.

Run the scanner with no reference inputs on every mapped segment.
Report exact matches, reference coverage, unmatched hypotheses, missing
reference keys, exclusions, and truncation, separately for curves and
2-D maps. Reference-incomplete unmatched hypotheses cannot all be
classified as false positives. The expanded layout catalog is a
development configuration, so same-data comparisons are not independent
generalization estimates. Verify on independent held-out ECU families
before claiming production performance.

No private reference records, images, names, addresses, model weights,
or benchmark results are included. The SDK has no runtime dependency on
ECU Studio AI. Synthetic regression fixtures only.
