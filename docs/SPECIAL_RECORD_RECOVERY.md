# Special-record recovery (v0.26)

The optional evidence API searches for otherwise excluded packed records.
It does not change the default hybrid population or trained rankers.

    from ecu_map_core.special_discovery import special_record_evidence
    extra = special_record_evidence(segments, hybrid_result)

Three separate stages retain exact typed-key hypotheses and provenance:
- Bounded flat axes: at least one monotone flat axis with different
  neighboring cells at both ends. Counts and payload bounds must fit.
- Float32 curves: float32 axis and payload with explicit count-first
  layouts. The optional magnitude guard permits zero and nonzero absolute
  values from 1e-12 to 1e12. This is a heuristic, not a physical limit.
- Bracketed records: recover a single packed record in a bounded gap
  between existing upstream record-span hypotheses. Include short axes
  from two points, wider types, and explicit zero/FF padding alternatives.
  Both boundaries must fit; no recursive propagation or crossing gaps.

Use original contiguous segments. The first two stages have per-stage
candidate and header-check limits; gap recovery has separate limits.
Truncation is reported. The bracket seeds are unverified, and a match
does not establish the true type, axis linkage, storage traversal, function
or unit. The API returns only keys absent from the entire original hybrid
population, including rejected and unscored candidates. It does not attach
old model scores to new hypotheses, since their population differs.

This is an experimental coverage extension, not a precision improvement.
Broad small-dimension scans and unrestricted extra profiles can greatly
increase candidate counts or hit scan limits; they are not enabled here.
Evaluate extra-key precision and coverage separately on new lineages
before adding the stage to default ranked recognition. Incomplete
references do not prove unmatched keys are false maps.

No private firmware, definition records, model parameters or measurements
are published. ECU Studio AI itself is unchanged.
