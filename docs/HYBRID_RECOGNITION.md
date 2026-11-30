# Hybrid recognition (v0.22)

The optional hybrid API runs the actual pinned ECU Studio detector
(use_definitions=False) and the independent broad inline scanner. It
unifies the two complete emitted packed populations by mapped payload
address, rows, columns, datatype and normalized byte order. It does
not identify map semantics or storage traversal solely from agreement.
Nonpacked records, candidates outside original mapped bytes, and
ranker-unsupported shapes are separately retained for audit. Original
Studio observations retain their scan base and native offset metadata.

    from ecu_map_core.hybrid import recognize_hybrid

    # For a raw BIN, supply its explicit base (zero for file offsets).
    result = recognize_hybrid([(0, raw_bytes)])
    ranked = recognize_hybrid([(0, raw_bytes)], private_model, threshold=.5)

For sparse HEX/S-record images pass their actual mapped segments.
Optional preserve_address_gaps=True constructs an FF-filled diagnostic
Studio input (32 MiB cap); the independent detector and features always
use original segments. Missing bytes are not recovered. The caller must
choose the same segmentation and gap mode used in training. Upstream
limits still apply, so exhaustive Studio search is unknown.

Training uses hybrid_population(data, inline_keys, studio_keys) on each
original contiguous segment, with local file-offset typed keys and
source flags. Schema 3 adds two source indicators to the existing 46
numeric features. The complete candidate population is required. No
absolute addresses, names, definitions or older model scores are used
as features. Labels are exact reference agreement, not verified
non-map/map classes. Concatenate the per-segment feature matrices only
in the private training environment; fit with
fit_ranker(x, y, hybrid=True, max_nonmatches=100000).
120 histogram gradient-boosted trees, at most 63 leaves; exact duplicate
and conflicting feature labels are handled before weighted sampling.
Numeric export is checked against sklearn; old models stay compatible
with their existing APIs, not this hybrid feature schema.

Evaluation must hold related firmware revisions together, train on
one group and measure on another, and report both exact reference
coverage and accepted-key agreement at explicit thresholds. Exclude
exact train/test feature overlap in a separate sensitivity measurement.
Nonmatches against incomplete references cannot all be called false
positives. No automatic semantic labels, verified axes or physical
conversion are claimed. This filter may reject real maps, including
upstream discoveries: rejected and unscored hypotheses remain available.
Without a model the raw union is returned; it is not a curated map list.

The actual upstream engine remains a separately installed GPL-3.0-only
dependency; see STUDIO_BACKEND.md. No changes to ECU Studio AI. No private
firmware, labels, metrics, derived records, or learned weights are bundled.
