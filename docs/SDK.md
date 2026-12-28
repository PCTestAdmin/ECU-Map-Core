# Integrated SDK (experimental v0.7)

The in-process entry point is ecu_map_core.analyze. It returns a
JSON-compatible schema v3 object from raw bytes, with independently reported
structural evidence, optional neural score, semantic topic and reference name.
No network, GUI, file writes, proprietary data or pretrained model is required.

    from ecu_map_core import analyze, PROFILES
    result = analyze(raw_binary, profiles=[PROFILES["u16_counts_inline_xy_u16"]],
                     max_attempts=100000)

Optional keyword arguments detection_model, semantic_model and reference_index
accept the respective local artifacts from the existing learning and semantic
modules. Use the learning installation extra to enable these features.
No fused confidence or verified function is produced. Only inline layouts
from scan_layouts are integrated here; standalone headerless window search
does not yet reconstruct axes and is not part of analyze. The scan has an
explicit attempt budget and a truncation flag. All returned addresses in this
API are file offsets. No native DLL or WinOLS adapter exists.

## Physical values from matched references

    from ecu_map_core.physical import ingest_physical
    examples, skipped = ingest_physical(a2l_text, firmware_lines)

This separate local API uses the mandatory identity and supported-layout
checks. It adds physical_payload and physical_axes for each accepted map,
with raw values retained. Supports A2L IDENTICAL, LINEAR and the affine
invertible subset of RAT_FUNC where raw=(b*physical+c)/f and b,f are nonzero.
The latter converts as physical=(f/b)*raw-c/b. Formula, nonlinear rational,
tables, unit overrides and unsupported methods remain unknown. External
axis conversion metadata must agree between the descriptor and axis object.
Signal names are reference identifiers, not automatically understood physical
quantities. A matched reference supports the metadata but is not independent
proof of actual ECU behavior.

Raw discovery never transfers a scale or unit from a content match alone.
Multiple firmware functions can share raw values. Topic classification is
not exact functional naming. Validation against unseen families and code
cross-references remains required.

Keep all reference inputs, outputs, indices and trained weights private.
Tests contain artificial data only.

### Static code evidence (v0.8)
Pass a firmware-bound CodeEvidence instance as code_evidence to analyze().
Candidate code evidence and code_groups are additive fields in schema v3.
See [Code Intelligence](CODE_INTELLIGENCE.md) for limits and exporter instructions.

## Unified mapped recognition (v0.48)

```python
from ecu_map_core import recognize_unified
result = recognize_unified(segments)
```

The default runs the compact independent inline search, without Studio or
reference inputs. Select `engine="studio"` for precision-first hybrid
recognition. Supply a reviewed catalog for relative layout search, two
locally trained layout models for a ranked queue, digest-bound boundaries
and payload anchors for headerless reconstruction, or reviewed reference
sources for neighborhood consensus. A mapped static code document enables
external-axis hypotheses on noncompeting candidates. Missing prerequisites
are reported as skipped stages; errors are not silently hidden. Same-start
competing typed keys and ambiguous stage observations enter the review
population. Stage-specific observations are retained. The result is not
exhaustive, calibrated or verified. Optional stages have their own budgets;
no private inputs or models are bundled.

Unified review also vetoes conflicting explicit axis identities, record starts
and storage orders at the same typed payload. A ranked layout queue retains
its actual expanded-catalog observations and selection score. Unselected
keys are counted; review/omission counts are passed to external-axis recovery
so a filtered population cannot be mistaken for complete input.

### Optional recovery with missing payload anchors

Provide `partial_chain_options={"max_missing_anchors": 1}` alongside the
reviewed catalog, digest-bound boundaries and payload anchors to enable the
partial headerless chain solver. The default strict solver is unchanged.
The optional stage can propose records whose independent payload start was
not observed, using observed catalog shapes and complete bounded tilings.
Its evidence remains reference-assisted and unverified, with an explicit
`inferred_anchor` flag. See [Axis Intelligence](AXIS_INTELLIGENCE.md).

### Recognition Intelligence (v0.52)

Use `recognize_unified(segments, intelligence_options={})` to opt into
the combined structural evidence review. It adds surface metrics, axis
fingerprints and same-start ranking. For multi-version positive/negative
learning and scale hypotheses, pass a local `fit_recognition_profiles`
model and the reviewed family/version identifiers. All outputs are review
hypotheses; the original recognition result remains intact. See
[Recognition Intelligence](RECOGNITION_INTELLIGENCE.md) for the full input
contract, examples, score policy, limitations and synthetic test results.

In v0.53, the optional recognition stage also compares reviewed positive
profiles across changed axis resolutions, with bounded native-knot
interpolation and explicit storage order. Set
`intelligence_options={"profiles": model, "family": family_id,
"target_version": target_version_id, "learned_alternatives": True,
"recover_generated_layouts": True}` to additionally validate learned
alternative geometries at existing payload starts against actual counted
inline layouts. Neither the original discovery population nor its verified
flags changes.
