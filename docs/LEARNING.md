# Local learning engine v0.4 (experimental)

This is a supervised multilayer perceptron with two hidden layers (32 and
16 neurons), using 19 numerical features from a candidate payload window.
It is a ranking component, not a complete map detector. It receives an
already selected numerical type and length. It does not infer dimensions,
axes, physical units, or function. Scores are uncalibrated.

Install optional dependencies locally:

    python -m pip install ".[learning]"

Prepare reference-backed examples with a matched A2L and HEX file:

    from ecu_map_core.learning import read_training_pair, evaluate_split, fit_model
    from pathlib import Path
    import json

    def read_pair(a2l, ihex):
        with Path(ihex).open(encoding="ascii") as f:
            return read_training_pair(Path(a2l).read_text(encoding="latin-1"), f)

    # Use different, independently documented firmware lineages.
    train = read_pair("private/train.a2l", "private/train.hex")
    test = read_pair("private/test.a2l", "private/test.hex")
    metrics, _ = evaluate_split(train, test)
    print(metrics)

    # Only after evaluation; save locally outside the source repository.
    model = fit_model(train)
    Path("private/model.json").write_text(json.dumps(model, allow_nan=False))

Inference without scikit-learn (NumPy required):

    from ecu_map_core.learning import score_window
    score = score_window([10, 20, 30, 40], "UWORD", model)

The positive examples are supported direct COM_AXIS payloads, with EPK
identity checks via read_training_pair. Negative examples are shifted
windows with the same length and type; they are reference nonmatches,
not verified non-map content. Exact duplicate payloads (same numeric
type and byte order) and conflicting labels are removed; all test payloads
seen in training are excluded. No near-duplicate guarantee is claimed.
Related software versions must be grouped together before splitting.
A single-class test is invalid, and fewer than 30 cases in either class
is flagged exploratory only, not a production acceptance threshold.

The fixed 0.5 score cutoff is not calibrated. Average precision and ROC AUC
are candidate-window measures, not full-firmware detection rates. A future
benchmark must enumerate candidates without reference-derived types or lengths
and measure exact address, dimensions, false positives per MiB and recall.
More independent ECU families and hard negatives are necessary.

No real firmware, reference labels, data hashes, extracted features or
trained weights are included in this repository. Keep all such artifacts
outside Git. This module does not write files or access the network.
