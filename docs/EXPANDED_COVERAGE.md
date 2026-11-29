# Expanded structural coverage and ranking (v0.19)

The existing fast scanner now has an optional non-strict monotonicity
mode: allow_repeated=True permits equal adjacent axis points if the axis
has at least one change and never reverses direction. A completely flat
axis is still rejected. With allow_descending=True, both monotone
directions are eligible. allow_constant=True permits finite constant
payloads. These are independent options; previous defaults are preserved.

    from ecu_map_core.fast_scan import scan_inline_keys, EXTENDED_PROFILES
    from ecu_map_core.ranking import candidate_features, fit_ranker, discover_ranked

    keys, diagnostics = scan_inline_keys(
        raw_bytes, profiles=EXTENDED_PROFILES,
        allow_repeated=True, allow_descending=True, allow_constant=True)
    ordered, features = candidate_features(raw_bytes, keys)
    # Private training data only: labels from reviewed exact typed keys.
    labels = [int(key in reviewed_truth) for key in ordered]
    model = fit_ranker(features, labels, expanded=True)
    result = discover_ranked(other_raw_bytes, model, expanded=True, threshold=.5)

Use an expanded-population model for expanded discovery. The feature
schema and portable numeric tree format remain compatible, but earlier
models were not trained on this broader candidate population. Expanded
training retains every distinct matching feature vector and samples a
bounded number of reference nonmatches (default 160000), weighted by the
inverse sampling fraction. It uses 180 histogram gradient-boosted trees
with at most 63 leaves. The trainer accepts up to two million feature
rows, the existing per-image candidate bound is unchanged. Exact
duplicate/conflicting training vectors are handled as before.

Wider candidate enumeration may substantially improve coverage while
increasing false hypotheses. It does not prove a candidate is a map.
Evaluate thresholds on separate validation groups and report coverage,
accepted-key agreement, incomplete-reference exclusions, scan limits,
and duplicate feature overlap. Nonmatches are not proven non-maps.
No automatic axes, storage order, names, scaling, external-axis geometry
or interpolation recognition is added by this change.

No original firmware, private metrics, reference records or trained
models are bundled. All local evaluation artifacts remain private.
ECU Studio AI is unchanged and is not a runtime dependency.
