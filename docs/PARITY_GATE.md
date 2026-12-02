# ECU Studio parity baseline and release gate (v0.13)

Reference: ECU Studio AI 1.21.0-rc2, commit
0df29ee6360f2efdfd195a058966ae7586e4c29c.
This version is a prerelease, not a production accuracy guarantee.

## Independent SDK

Install with python -m pip install ".[learning,code]".

    from ecu_map_core import analyze_full, scan_legacy_refs
    evidence, report = scan_legacy_refs(
        raw_binary, architecture="c16x",
        segments=private_segments, code_ranges=private_code_ranges)
    result = analyze_full(raw_binary, code_evidence=evidence)

analyze_full runs the independent inline, unanchored surface and optionally
code-anchored detectors. It preserves exact typed-key observations, optional
local model scores, competing same-start interpretations and external axis
hypotheses. The latter still require function identities from a suitable
reference export. It reports per-stage budgets and rank omissions.
Surface detection needs NumPy. No external program is a dependency of
the independent pipeline.

The new legacy scanner recognizes selected immediate address patterns on
C16x/ST10 (R4/R5 page/offset), 8051 (DPTR) and HC11 (LDX/LDY). It is a
bounded byte-pattern sweep of caller-specified regions, not a disassembler
or automatic architecture identification. M68k and SH-2 are still open.
It emits address-formation hypotheses, not proof of a memory access or
lookup call.

## Explicit local Studio reference mode (separate developer tool)

Install the reviewed Studio version separately in an authorized local
environment. No automatic download or runtime fallback is performed.

    python tools/studio_reference.py scan private.bin
    python tools/studio_reference.py scan private.bin --flow
    python tools/studio_reference.py definitions private.bin --definition private.xdf
    python tools/studio_reference.py transfer target.bin --source source.bin --definition source.a2l

The tool invokes the actual upstream scanner, profile/architecture
identification, axis objects, function relations and optional experimental
TriCore flow. Definition and transfer operations call upstream readers
and sister-version transfer. The output explicitly says external backend
and independent_core=false; it is not the independent SDK's achievement.
The tool checks the installed version; only the CI checkout pins the
actual commit. The local installation must be trusted and reviewed.
No sandbox or network isolation of that separately installed code is
provided. Do not publish any output. GPL-3.0 obligations must be reviewed
before distributing an integrated product or combined software.

The dedicated GitHub Actions integration job checks out the fixed public
Studio commit and uses generated synthetic input only. It compares the
actual upstream scan output with the reference wrapper and checks a CSV
import. This is a transport/compatibility check, NOT independent parity.

## Independent comparison

    python tools/compare_studio.py private.bin truth.json --lineage local_family_A

Use --independent and --complete-reference ONLY when justified by the
private benchmark manifest. The runner disables bundled definitions and
compares packed row-major 2D typed payload keys: exact start, row/column
shape, datatype, byte order. It records scope, unsupported rows, rank
omissions and elapsed times. Separate budgets can cause incomplete scans.

Collect each output's case object privately and call parity_gate(cases).
Default policy requires at least four independently attested lineages,
at least 30 distinct truth maps per case, complete references, no partial
scans or duplicate images, and no precision or recall loss on any case.
An external Studio backend cannot pass as an independent implementation.
The case documents and attestations are not authenticated by this tool.
Even a passing gate is limited to exact typed geometry on the supplied
cases. Names, axes, scaling, function roles, CPU coverage and performance
need separate tests. No whole-product parity or release is granted.

## Current blockers

Native profile and region inference, general row-pitch inference, M68k
and SH-2, robust lookup argument and control/dataflow analysis, verified
external-axis linking, independent XDF and RomRaider imports, full
function metadata, and reviewed model release gates remain outstanding.
Real firmware comparison has not been performed in this development round.
The private images, definitions, indices, hashes, weights and outputs must
remain outside Git.
