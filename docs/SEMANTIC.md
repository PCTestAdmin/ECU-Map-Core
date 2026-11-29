# Semantic grouping and local reference identification (v0.6)

These are distinct, experimental methods; neither proves ECU function.

Install optional dependencies with python -m pip install ".[learning]".

## Reference matching
Use index_reference_pair(a2l_text, firmware_lines) from
ecu_map_core.semantic to build a private in-memory index. It performs
the existing EPK gate and strict supported reference extraction.
Pass the same index to add further reference pairs.

    index, skipped = index_reference_pair(a2l_text, firmware_lines)
    result = index.identify(candidate)

The candidate must already contain decoded axes, values, datatype and
storage_order. This is not integrated with the raw-window scanner.
Fingerprints are exact typed content hashes, independent of address and name.
If multiple reference names match, return alternatives and no selected name.
One reference name is still only a reference-match hypothesis: a different
firmware can use identical values for another function, or use a different
symbol for the same function. Never treat it as verified.

## Semantic classification

    rows, skipped = prepare_reference_pair(a2l_text, firmware_lines)
    model = fit_topics(reviewed_rows)
    result = predict_topic(candidate, model)

The 30 numeric features use payload statistics and raw axis properties;
no description, symbol, address, or firmware ID is given to the classifier.
A multiclass logistic regression baseline learns from topic labels.
suggest_topic uses generic German/English description terms as weak
labels, rejecting descriptions mentioning multiple topics. These are
topics, not precise names, units, scaling, or verified technical functions.
Human-reviewed labels should replace or reject those suggestions before
production training. Explicitly reviewed out-of-scope examples may use
other_reviewed. Unlabelled records are not automatically negatives.
The default minimum of five examples per class is a computational floor,
not a sufficient dataset size.

Prediction can abstain on score, margin, or out-of-training-range features.
Scores are uncalibrated and the range check is not a reliable general
out-of-distribution detector. A closed-set model can still mislabel unknown
functions, especially without reviewed out-of-scope data.

evaluate_topics accepts caller-supplied grouped train/test rows, excludes
exact duplicate fingerprints and identical numerical features, and reports
coverage and agreement with the supplied labels. It does not ensure
near-duplicate independence, and weak-label agreement is not verified
functional accuracy. Group by ECU lineage, reserve independent families,
and separately validate unknown-class rejection.

Never upload reference indices, actual examples, symbols, descriptions,
weights or private evaluation inputs. Only generic implementation and
synthetic tests are included.
