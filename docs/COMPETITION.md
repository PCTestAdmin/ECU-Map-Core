# Joint candidate selection (v0.25)

The existing hybrid ranker scores each typed packed payload hypothesis.
Several high-scoring interpretations may describe the same bytes,
including different shapes or data types. The optional competition
selector compares them as a population.

    from ecu_map_core import recognize_hybrid, select_hybrid_competitors

    hybrid = recognize_hybrid(segments, private_hybrid_model)
    selected = select_hybrid_competitors(hybrid, threshold=.5, mode="interval")

The three modes are:
- raw: every candidate at or above the threshold.
- start: highest score per starting address (overlaps at different starts remain).
- interval: weighted interval scheduling over half-open payload byte
  intervals, maximizing sum(score - threshold + 1e-12). Dynamic
  programming uses sorted interval endpoints and binary search.
  This is a global optimum for that objective, not for verified map accuracy.

Ties are deterministic. No scores are calibrated probabilities. Selection
is explicit and optional; it does not change original Studio output or
the hybrid ranker. All competing alternatives, below-threshold rows,
and unscored observations remain available, and no new typed keys are
generated. The selector only considers scored, packed payloads, not axes
or complete record spans. Real aliasing or overlapping maps can be valid,
and the best numerical objective may discard them. It must not be used
as an editing authorization or automatic confirmation of map geometry.

A complete scored hybrid population is required. Re-thresholding uses
both original accepted and rejected rows, not just the current shortlist.
Studio's internal limits and unknown exhaustive coverage remain. The
new API consumes the existing schema-3 model output; no retraining
or new model format is required.

Compare raw, same-start, and nonoverlapping selection at multiple
thresholds on grouped held-out firmware, including recall at comparable
reference agreement. Do not select deployment thresholds by maximizing
the test data result. Incomplete reference labels are not confirmed
negative examples. No real reference data, learned weights, or private
measurements are included here. ECU Studio AI is unchanged.
