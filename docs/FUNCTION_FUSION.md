# Fused function naming (v0.37 experiment)

The optional decision layer combines the v0.35 surface and v0.36 graph
models with optional already-computed reviewed reference retrieval results.
It evaluates the graph once, retains individual hypotheses and never changes
the existing detection population. Train both models with the same reviewed
label vocabulary and compatible discovery configuration.

```python
from ecu_map_core import fit_function_namer, fit_context_namer, recognize_function_names
surface = fit_function_namer(reviewed_rows)
context = fit_context_namer(reviewed_rows)
out = recognize_function_names(segments, candidates, surface, context,
                               code=code_descriptors,
                               references=[adaptive_reference_result])
```

The blind decision accepts a supported context hypothesis unless the surface
model disagrees or the context model reports conflicting views. A surface-only
hypothesis is withheld by default; exact typed reference axis agreement can
corroborate it in the separately labelled reference-assisted path. Reference-only
names are never promoted. Conflicting names, axis identities or ambiguous
reference locations veto the fused result, leaving the blind decision visible.
Missing/unknown axis locations cannot corroborate a name. References must be
complete digest-bound outputs of the supported library, landmark, similar
or adaptive record APIs. Distinct reference methods are not independent votes.

All output names are unverified hypotheses. This cannot establish function
identity, physical scaling, legal use or safety. A conflict may reject a correct
name; correlated models may agree on an incorrect name. Unknown-class
rejection is heuristic and not a calibrated open-set guarantee. No aliases
are guessed; use a consistent reviewed vocabulary. Reference-only keys are
counted but not added to detection results.

The synthetic matrix evaluates correct learned cases, agreeing references,
wrong-name references, ambiguous locations and out-of-distribution numeric
surfaces. Injected reference records and code metadata in that matrix are
deliberate test fixtures, not independently measured reference errors or real
ECU disassembly. A separate integration test invokes actual adaptive retrieval.
Keep all real data and learned weights local; independently reviewed ECU-family
holdouts are still required.

## Local reference evaluation

`evaluate_fused_inventory(out, reviewed_inventory)` compares the four views
(surface, context, blind fusion, final fusion) using exact typed mapped keys.
It reports matched and missing reviewed keys, accepted correct/wrong names,
abstentions, name agreement among accepted reviewed keys and reviewed-name
recall over the reviewed inventory. Conflicting and unreviewed references are
excluded. Names outside a partial reference are reported as unreviewed, not
false positives. Use `complete_reference=True` only with an independently
established exhaustive inventory for the candidate scope; unreviewed or
conflicting records are rejected in this mode. This evaluator does not prove
training/test independence: retain whole ECU lineages in local holdouts.
The adaptive-rescue integration test uses synthetic model-training variations
of the target shape to exercise the API, not an independent accuracy sample.
