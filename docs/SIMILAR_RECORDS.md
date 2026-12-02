# Tolerant inline reference retrieval (experimental v0.33)

Inspired by publicly documented WinOLS similar-project map transfer, ECM Titanium
Driver association, and StageX similar-map comparison. This is independently
written code, not a reconstruction of proprietary algorithms.

```python
from ecu_map_core import discover_similar_records
result = discover_similar_records(source_segments, target_segments,
                                  reviewed_definitions, same_lineage=True,
                                  hybrid=hybrid_result)
```

Source definitions use the same reviewed mapped-image schema as the reference
library, including exact inline axes and source image digest. The new path
finds exact informative record prefixes at all byte alignments and compares
the typed numeric payloads. It rejects large normalized RMS or peak error,
ambiguous source-to-target locations and competing source observations.
Only a unique, nonconflicting caller-attested same-lineage match receives a
name hypothesis; otherwise names are alternatives. Axes and functions are
not verified; no scaling is inferred. No hybrid ranking or blind metrics
are changed. Separate ambiguous hypotheses are returned for review.

Defaults (RMS <= 0.10 of source range or 10% of maximum absolute value,
whichever is larger; peak <= 0.30; nearest-location margin >= 0.035) are
experimental and not calibrated on real ECUs. Only nonconstant payloads
of 8–4096 cells and informative unchanged inline prefixes of 12–4096
bytes with strictly monotone nonoverlapping axes are supported.
Changes to axes, external axes, changed storage order or dimensions and
cross-lineage semantic assignment are outside scope. Search bytes,
prefix hits, records and numeric work are bounded; exceeding a budget
raises rather than returning misleading partial success.

The synthetic regression compares the exact template, linked transfer and
combined reference library against a relocated record with altered payload
and surroundings plus a same-prefix dissimilar decoy. Separate tests check
duplicate positions, conflicting names, cross-lineage abstention, mapped
gaps, source identity, budget limits and unchanged hybrid population.
A second deterministic matrix exercises uint16 little-endian, int16 big-endian,
uint32 big-endian and float32 little-endian records under exact, altered,
dissimilar and duplicate target conditions (16 cases). It prints exact-key
and correct-name counts, plus unexpected proposals for each of the four
methods. This is a constructed capability check, not a measured real-firmware gain.

Public inspiration:
- https://www.evc.de/en/service/q1607.asp
- https://www.alientech-tools.com/en/ecm-titanium/
- https://stagex.ai/

Keep all real firmware, labels, reference libraries and results local.
