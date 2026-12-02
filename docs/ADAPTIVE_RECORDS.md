# Adaptive count-anchored reference retrieval (v0.34 experiment)

`discover_adaptive_records(source_segments, target_segments, reviewed_definitions,
same_lineage=True, hybrid=hybrid_result)` is an opt-in extension of v0.33.
It uses only caller-reviewed inline source layouts with explicit count_fields
(as exported by reference_inventory), not target definitions or known offsets.

The exact count anchor is searched at every byte alignment. All non-axis prefix
bytes must still match. Source count values, nonoverlap and dimension agreement
are checked. Each axis must retain strict monotonic direction and pass a
range-relative RMS magnitude and spacing check (default 0.12; maximum
individual deviation 0.24). Payload RMS and peak checks retain v0.33 defaults.
The joint score is the worst component RMS; competing locations and names
are retained separately, and no function is verified. Same-lineage attestation
is required for a name hypothesis. The v0.33 default and autonomous hybrid
population are not replaced. No scaling, axis resizing, external axes or
arbitrary unit conversion is inferred. Exact count anchors can be common;
strict work limits stop the search rather than silently returning partial results.

## Synthetic evaluation

The deterministic comparison matrix contains four encodings and eight conditions:
exact, changed payload only, changed axes and payload, wrong axis magnitude,
wrong direction, wrong payload, wrong count, duplicate location. It compares
the existing family edge discovery, v0.33 exact-axis retrieval and adaptive
retrieval on the same mapped inputs. Counts are exact typed-key matches,
correct name hypotheses and unexpected accepted proposals. All data are
synthetic; thresholds are uncalibrated and results do not establish real ECU
accuracy, cross-family naming or competitor parity.

Real references, firmware, models and metrics remain local.
