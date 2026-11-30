# Header-aware hybrid ranking (v0.25)

The new optional schema-5 model adds 20 header and axis features to the
48-feature hybrid representation. For each typed candidate, compatible
packed profiles are checked backwards from the proposed payload start.
Dimension counts, finite nonconstant monotone axes, and byte bounds
must match. The features summarize layout ambiguity, count width,
padding, mixed axis types, sign/byte order hypotheses, monotonicity,
normalized step size, axis range, minimum and alignment. The best
axis-quality hypothesis supplies selected summary features. It is not
declared to be the correct record layout. No target A2L, absolute
address, definition name or verified function is used.

    from ecu_map_core.hybrid import hybrid_population
    from ecu_map_core.header_features import inline_header_features
    from ecu_map_core.ranking import fit_ranker
    import numpy as np

    keys, features, unsupported = hybrid_population(segment, inline_keys, studio_keys)
    features = np.column_stack((features, inline_header_features(segment, keys)))
    # concatenate aligned per-segment matrices and private reference labels
    model = fit_ranker(features, reviewed_labels, header=True, max_nonmatches=100000)

The same feature schema is produced automatically by recognize_hybrid
when given a schema-5 model. It requires the default broad profile
configuration, permits only explicit budget overrides, and rejects an
incomplete inline scan. The model uses 120 histogram gradient-boosted
trees and the existing numeric-only export and validation. Prior
models and recognition APIs remain compatible.

    from ecu_map_core import recognize_hybrid, select_hybrid_competitors
    result = recognize_hybrid(segments, private_header_model)
    selected = select_hybrid_competitors(result, threshold=.9, mode="interval")

The optional competition selector preserves rejected and unscored
alternatives. A chosen packed payload is not a verified map; the
algorithm may suppress a legitimate overlapping or aliased payload.

Evaluate against held-out firmware groups and compare complete
reference coverage and selected-key agreement, not only scores.
Same-start and interval selection do not generate new raw keys. The
new model cannot solve external-axis linking, storage traversal,
semantic naming or scaling. Configuration/threshold selection requires
independent validation. No private inputs, learned weights, names,
addresses or benchmark measurements are included. ECU Studio AI
remains unchanged.
