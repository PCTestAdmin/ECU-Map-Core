# Multi-view hybrid ranking (v0.31)

The optional schema-8 ensemble extends the existing reference-free hybrid
candidate ranking. It does not change the original candidate generator
or combine family/template proposals with the trained population.

Three views share the same candidate keys:

| View | Features | Weight |
| --- | ---: | ---: |
| Axis-aware structural baseline (schema 5) | 60 | 0.6 |
| Typed-record recurrence (schema 6) | 76 | 0.2 |
| Original-engine neighborhood (schema 7) | 88 | 0.2 |

The additional 16 recurrence features measure non-overlapping same-type
and shape neighbors, local density, equal spacing, repeated spacing
chains, and recurrence of sampled payload and local context signatures.
The additional 12 original-engine neighborhood features measure relative
distances, densities, boundaries and typed neighbors from the actual
Studio-origin hypotheses. They are evidence, not true-map labels.
No absolute addresses, source definition names, hashes themselves or
target references enter the inference features. The complete population
and original mapped-segment boundaries are important.

## Local training

```python
import numpy as np
from ecu_map_core.hybrid import hybrid_population
from ecu_map_core.hybrid_ensemble import ensemble_features
from ecu_map_core import fit_hybrid_ensemble

keys, base, unsupported = hybrid_population(segment, inline_keys, studio_keys)
x = ensemble_features(segment, keys, base)
# Supply locally reviewed exact-key labels aligned to keys.
model = fit_hybrid_ensemble(x, reviewed_labels)
```

For multiple segments concatenate aligned feature matrices and labels,
not raw firmware. All three views use the same hard-nonmatch training
protocol as the axis-aware baseline. Each has 180 histogram gradient-
boosted trees and a separately validated portable numeric representation.
Exact duplicate feature vectors and contradictory labels are handled per
view. The combined model is a numeric-only JSON document; do not commit
it or distribute proprietary training artifacts.

## Inference

```python
import json
from pathlib import Path
from ecu_map_core import recognize_hybrid

model = json.loads(Path("private_multiview_model.json").read_text())
result = recognize_hybrid(segments, model=model, threshold=0.5,
                          include_view_scores=True)
```

The optional view_scores and rank_disagreement fields contain each
member's score and their maximum-minus-minimum range. Use disagreement
as a review signal; it is not a calibrated probability or proof of error.
The threshold applies to the weighted mean, not to a different
population or to a verified functional classification. Rejected and
unscored hypotheses remain available. Existing schema-3 and schema-5
models continue to work. Standalone schema-6 and schema-7 members are
internal views, not independent discovery APIs.

## Evaluation and limitations

Keep related firmware in the same split. Compare on identical reference
grades and per-image output budgets as well as Average Precision. The
weights were selected in exploratory development comparisons; independent
families are needed for confirmatory testing. Additional context can
overfit a family, and a single view or another weighting may be stronger
at a particular output budget. Evaluate disagreement separately from
ranking. No new raw detection, autonomous naming, verified axis links,
physical conversion or competitor superiority is established by this
model. Family/code evidence remains a separate extension. No private
firmware, references, scores, benchmark numbers or model parameters are
included in Git. ECU Studio AI is unchanged.
