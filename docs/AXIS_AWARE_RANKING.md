# Axis-aware hybrid ranking (v0.25)

The existing Studio + independent typed-key population remains unchanged.
Schema-5 models append 12 local axis/header/boundary features to the
48 hybrid features. The extractor tests compatible broad-profile layouts
at the preceding bytes of each typed key; counts must match, axes must
be finite, nonconstant and monotone, and reads stay within the segment.
Aggregate features include profile multiplicity, axis variation, regularity,
magnitude, alignment and distances to plausible adjacent record boundaries.
These are numeric observations, not proof of actual axis links.

    from ecu_map_core.hybrid import hybrid_population, recognize_hybrid
    from ecu_map_core.axis_context import axis_context_features
    from ecu_map_core.axis_ranker import fit_axis_ranker
    import numpy as np

    keys, base, unsupported = hybrid_population(segment, inline_keys, studio_keys)
    features = np.column_stack((base, axis_context_features(segment, keys)))
    # Private local training; labels from exact reviewed reference-key agreement.
    model = fit_axis_ranker(features, reviewed_labels)
    result = recognize_hybrid(other_segments, model, threshold=.95)

Use complete populations and consistent segmentation and search settings.
The initial 100-tree model samples reference nonmatches uniformly; its
training-only scores define difficult (score >= .1) and other nonmatches.
The final 180-tree model samples each stratum separately, with inverse
sampling weights and positive sample weight 5. Exact duplicate vectors
and conflicting labels are resolved before training. The numeric model
export is verified against sklearn. Schema-3 models remain compatible.

The optional conflict_selection.select_intervals() accepts unique
(mapped address, rows, columns, datatype, byte order) keys paired with
rank scores. It provides same-start or weighted nonoverlapping views.
Keep alternatives: overlapping real calibrations can exist. The policy
is not automatically applied to the hybrid results.

Measure on grouped holdouts, using equal per-image output budgets as
well as threshold tables and Average Precision. Scores are uncalibrated;
different model thresholds and pooled group ordering need care. New
feature choices and sampling should be validated on new ECU lineages
before release. Incomplete references mean nonmatches are unconfirmed,
not necessarily false maps. This version does not increase raw coverage,
resolve external axes, assign verified names, or establish physical scaling.
No private examples, metrics, model weights or firmware are published.
The original ECU Studio engine is unchanged.
