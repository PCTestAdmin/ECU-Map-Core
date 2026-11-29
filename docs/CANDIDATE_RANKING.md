# Local candidate ranking (v0.18)

The optional ranking stage learns from actual candidate hypotheses, not
only reference-derived shifted windows.

    from ecu_map_core.ranking import candidate_features, fit_ranker, discover_ranked
    from ecu_map_core.fast_scan import scan_inline_keys, EXTENDED_PROFILES
    keys, report = scan_inline_keys(raw_bytes, profiles=EXTENDED_PROFILES)
    ordered, features = candidate_features(raw_bytes, keys)
    # Private training only; independently reviewed typed truth keys:
    labels = [int(key in reviewed_truth) for key in ordered]
    model = fit_ranker(features, labels)
    result = discover_ranked(other_raw_bytes, model, threshold=.5)

The 38 features include dimensions, storage type, directional payload
variation, surrounding byte statistics and alignment modulo two/four.
No absolute address, name or ECU family ID is used. Histogram gradient
boosting uses weighted rare-match labels. Exact duplicate feature rows
are removed and conflicting labels dropped. The numeric tree model
requires only NumPy for inference. Training uses sklearn and verifies
the export against predict_proba; incompatible private exporter
structures may require updating. No executable pickle is loaded.

Scores are not calibrated probabilities. Nonmatches in incomplete
references are not proven non-maps. Higher thresholds trade recall
for agreement among selected keys. All rejected keys remain visible.
No axis identity, name, scaling, function or storage-order verification
is implied. Missing structural candidates cannot be recovered by ranking.

Evaluate using separate grouped firmware lineages, not random rows.
Keep related revisions in the same partition. Report total truth
coverage, accepted-key agreement, nonmatches, candidate retention and
exact train/test feature overlap. Similar firmware can still contaminate
the split. Choose operating thresholds on a separate validation set.
The model is not a production release.

All training data, model parameters and real benchmark results remain
private. No ECU Studio AI runtime dependency or changes to that project.
