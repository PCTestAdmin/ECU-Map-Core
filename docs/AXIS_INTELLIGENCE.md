# External axis co-reference hypotheses (experimental v0.11)

The new module associates potential external count-prefixed axis records
with existing typed payload hypotheses. It is inspired by ECU Studio AI's
separation of stored axis objects, references and equal-valued copies,
without copying its implementation.

    from ecu_map_core import AxisProfile, link_axes
    axes = link_axes(raw_binary, evidence, combined,
                     profiles=[AxisProfile("uint16","uint16","little")])

The input is the output of fuse_candidates and a CodeEvidence object for
the identical raw image. For each payload start, the scanner considers
targets referenced by the same imported static function. It tests the
expected point count, mapped storage bounds, finite values and nonconstant
monotonicity (including equal neighboring points). It accepts configurable
count/value widths and byte order. Axis objects are grouped by storage
header offset and conflicting type/length interpretations retained.
Equal values at different addresses are not merged.

Only references with known function identities can contribute. The current
in-process TriCore address-pair scanner has no function identities, so it
cannot provide this evidence by itself. A reviewed static reference export
with function boundaries is needed. Even a same-function reference can
point to unrelated data. This is not verified lookup argument recovery,
and no axis is automatically chosen. Square tables remain orientation
ambiguous; two hypotheses may even overlap. Fixed/computed axes, pointer
chains, padding, mixed endian records and physical signal names are not
inferred.

Budgets bound map count and profile checks. Options beyond the configured
per-axis maximum are counted; no uniqueness inference is made. Input
truncation and rank omissions are propagated. All results are private.
No real firmware, model weights or private reference data are published.

## Validation

Synthetic tests check shared storage, equal-valued copies, square-table
ambiguity, missing function evidence, bounds, digest mismatch and resource
limits. Real-ECU axis association precision and recall remain unmeasured.
