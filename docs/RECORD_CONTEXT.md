# Record-context hybrid ranking (v0.25)

The existing blind hybrid candidate population remains unchanged. The
new optional schema-5 ranker augments the 48 existing hybrid features
with twelve features derived from possible inline record layouts.

For each typed payload hypothesis, reverse-check the compatible packed
profiles and count fields in the original mapped segment. Reject
nonfinite, nonmonotone or completely flat axis interpretations for this
evidence. Retain numeric summaries: matching layout count, strict and
ascending axis evidence, axis spans, repetition fraction, axis and
count widths, header alignment and exact candidate boundary adjacency.
Features may aggregate different competing layout interpretations;
they are not an accepted layout, an axis identity or a code reference.
No absolute addresses, definition values, names or family IDs enter
the model. Train on the same scan configuration and segment boundaries
used for inference. Raw candidate coverage is not increased by ranking.

    from ecu_map_core.hybrid import hybrid_population, recognize_hybrid
    from ecu_map_core.record_features import record_features
    from ecu_map_core.ranking import fit_ranker
    from ecu_map_core.conflicts import review_hybrid

    # Private training for each original segment:
    keys, base, unsupported = hybrid_population(raw, inline_keys, studio_keys)
    features = record_features(raw, keys, base)
    # labels are exact reference agreement; concatenate private groups
    model = fit_ranker(features, reviewed_labels, record_context=True,
                       max_nonmatches=100000)
    hybrid = recognize_hybrid(target_segments, model, threshold=.5)
    review = review_hybrid(hybrid, threshold=.95, method="greedy")

Schema 5 uses 60 features and 120 histogram gradient-boosted trees.
Prior model schemas remain supported. Scores are uncalibrated.
The optional review step ranks competing packed payload intervals:
greedy chooses strongest-first using compressed interval queries;
weighted uses dynamic programming to maximize the sum of positive
log-odds margins over the selected threshold. Both are review
heuristics, not physical constraints or verified map identities.
Actual maps may overlap or alias. Preserve all competing, below-threshold
and unscored hypotheses separately. No candidate is modified by review.

Compare grouped held-out results at multiple thresholds against the
same underlying candidate population and prior model. Exact reference
matches concern mapped address, rows, columns, datatype and byte order;
they do not verify axes, storage traversal, names or units. A score
threshold is not a probability. Incomplete reference labels mean
nonmatches are unconfirmed, not proven non-maps. Related builds can
distort estimates; independent ECU family validation remains required.
Choose review method and operating threshold on separate validation
data before deployment. Review can discard correct overlapping maps.
No private inputs, references, metrics or learned weights are bundled.
The actual upstream recognition engine remains unchanged.
