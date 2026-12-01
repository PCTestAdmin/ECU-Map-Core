# Intelligent function naming (v0.35 experimental)

Train locally on decoded, reviewed records with explicit names and independent
software-lineage groups. The inference API needs the numerical record, axes
and storage order, but no matching reference firmware, address or symbol.

```python
from ecu_map_core import fit_function_namer, predict_function_name, name_mapped_candidates
model = fit_function_namer(reviewed_rows)
prediction = predict_function_name(decoded_candidate, model)
annotations = name_mapped_candidates(segments, mapped_candidates, model)
```

A training row contains example (axes in X/Y order, values in documented
ROW_DIR or COLUMN_DIR, A2L datatype), name, group, reviewed=True. At least
four distinct examples and two groups per name are required. The name
vocabulary is supplied by the reviewer; no built-in physical-name rules,
private labels, weights or fixed OEM naming database are shipped.

56 features include the prior 30 numeric features plus a 4x4 coarse logical
surface, directional gradient statistics and curvature. Group-balanced
class prototypes, distance rejection and nearest-class margin produce a
separate unverified name hypothesis. The default margin and radius padding
are experimental, not calibrated probabilities. Conflicting feature vectors
are excluded; exact duplicate vectors do not count as independent evidence.
The evaluator rejects shared lineage groups and removes train/test duplicates.
Related images must be assigned the same group by the caller.

Mapped inference validates the image digest and reads only bounded actual
segments. Explicit packed typed axes and storage order must be available; unknown
or ambiguous metadata abstains. Hybrid results can be passed directly: the
adapter uses consistent native Studio observations with exact typed keys,
explicit axis types and matching stored axis values to corroborate byte order.
Unknown, conflicting, strided or overlapping layouts are not named. Existing discovery results and names are
not overwritten. It does not infer a missing axis or prove physical units,
function identity or calibration correctness. The optional v0.36 [contextual naming](CONTEXT_NAMING.md) layer adds graph and code-context features. Genuinely unseen function labels remain future work.

The generated comparison deliberately holds row multiset and flattened
statistics constant while varying the spatial arrangement. Four artificial
classes use familiar topic strings solely as test labels. It evaluates
held-out synthetic lineage groups against the old logistic topic classifier.
This is not evidence that actual boost, rail, torque or driver-demand maps
have those shapes. Use independently reviewed real ECU families locally
before promoting this model to default naming.
