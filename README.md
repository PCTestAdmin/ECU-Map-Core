# ECU Map Core

**An embeddable intelligence engine for automotive ECU calibration analysis.**

Local and offline · Read-only · No external AI services · Python 3.10+

## Project status

The default branch currently contains the experimental v0.1.0 baseline.
Active development has progressed to **v0.25.0**, available in the
[development branch](https://github.com/PCTestAdmin/ECU-Map-Core/tree/feature/competition-selection-v0.25).
The latest [full README and SDK examples](https://github.com/PCTestAdmin/ECU-Map-Core/blob/feature/competition-selection-v0.25/README.md)
describe that development version. These changes are not yet merged into
main and are not a production release.

| Development milestone | Status |
| --- | --- |
| v0.2 – typed binary layouts | [PR #1](https://github.com/PCTestAdmin/ECU-Map-Core/pull/1) |
| v0.3 – local A2L / HEX reference pipeline | [PR #2](https://github.com/PCTestAdmin/ECU-Map-Core/pull/2) |
| v0.4 – neural candidate scoring | [PR #3](https://github.com/PCTestAdmin/ECU-Map-Core/pull/3) |
| v0.4.1 – Motorola S-record | [PR #4](https://github.com/PCTestAdmin/ECU-Map-Core/pull/4) |
| v0.5 – definition-free candidate enumeration | [PR #5](https://github.com/PCTestAdmin/ECU-Map-Core/pull/5) |
| v0.6 – semantic topics and reference matching | [PR #6](https://github.com/PCTestAdmin/ECU-Map-Core/pull/6), synthetic CI passed |
| v0.7 – integrated SDK and physical interpretation | [PR #7](https://github.com/PCTestAdmin/ECU-Map-Core/pull/7), synthetic CI passed |
| v0.8 – static code evidence and exact benchmark | [PR #8](https://github.com/PCTestAdmin/ECU-Map-Core/pull/8), synthetic CI passed |
| v0.9 – code-anchored geometry | [PR #9](https://github.com/PCTestAdmin/ECU-Map-Core/pull/9), synthetic CI passed |
| v0.10 – in-process TriCore and typed candidate fusion | [PR #10](https://github.com/PCTestAdmin/ECU-Map-Core/pull/10), synthetic CI passed |
| v0.11 – external axis intelligence | [PR #11](https://github.com/PCTestAdmin/ECU-Map-Core/pull/11), synthetic CI passed |
| v0.12 – ECU Studio parity, surface search and name transfer | [PR #12](https://github.com/PCTestAdmin/ECU-Map-Core/pull/12), synthetic CI passed |
| v0.13 – unified independent pipeline and pinned reference baseline | [PR #13](https://github.com/PCTestAdmin/ECU-Map-Core/pull/13), SDK CI passed; separate reference integration unconfirmed |
| v0.14 – image context and mixed-width records | [PR #14](https://github.com/PCTestAdmin/ECU-Map-Core/pull/14), SDK CI and Studio reference integration passed after fixture correction |
| v0.15 – independent definition interoperability | [PR #15](https://github.com/PCTestAdmin/ECU-Map-Core/pull/15), SDK CI and Studio reference integration passed |
| v0.16 – bounded TriCore flow and reviewed lookup contracts | [PR #16](https://github.com/PCTestAdmin/ECU-Map-Core/pull/16), SDK CI and reference integration passed |
| v0.17 – vectorized inline discovery | [PR #17](https://github.com/PCTestAdmin/ECU-Map-Core/pull/17), SDK CI and reference integration passed |
| v0.18 – learned candidate ranking | [PR #18](https://github.com/PCTestAdmin/ECU-Map-Core/pull/18), SDK CI and reference integration passed |
| v0.19 – expanded coverage and local retraining | [PR #19](https://github.com/PCTestAdmin/ECU-Map-Core/pull/19), SDK CI and reference integration passed |
| v0.20 – broad mixed-axis discovery and contextual ranking | [PR #20](https://github.com/PCTestAdmin/ECU-Map-Core/pull/20), SDK CI and reference integration passed |
| v0.21 – actual ECU Studio recognition backend | [PR #21](https://github.com/PCTestAdmin/ECU-Map-Core/pull/21), SDK and integration CI passed |
| v0.22 – hybrid recognition | [PR #23](https://github.com/PCTestAdmin/ECU-Map-Core/pull/23), SDK and integration CI passed |
| v0.23 – anchored reference-assisted recognition | [PR #24](https://github.com/PCTestAdmin/ECU-Map-Core/pull/24), SDK and integration CI passed |
| v0.24 – blind constant storage evidence | [PR #25](https://github.com/PCTestAdmin/ECU-Map-Core/pull/25), SDK and integration CI passed |
| v0.25 – header-aware hybrid ranking and joint selection | [PR #26](https://github.com/PCTestAdmin/ECU-Map-Core/pull/26), pending CI validation |

The goal is a separate headless SDK for other calibration applications, not a new editor. The v0.21 primary recognize() API directly uses the actual ECU Studio recognition engine. Earlier independent detectors remain research alternatives. The development branch combines structural evidence,
optional local neural scoring, semantic topic hypotheses and reference
name suggestions. Physical conversion is supported only from matched
reference metadata. Static cross-reference import and candidate association are implemented in the development branch; the initial Ghidra adapter has not been tested in Ghidra. Full autonomous map identification, indirect code analysis, a native DLL and WinOLS integration remain development goals.
No real-firmware accuracy or verified vendor integration is claimed.

The v0.9 architecture review draws on ECU Studio AI and adds a standalone bounded variable-rectangle search at imported static reference targets. Native CPU decoding, external axis linking and relocation-aware name transfer remain open.

The v0.10 development branch adds an optional in-process Capstone TriCore adapter for adjacent address-formation instructions and same-image candidate fusion. CPU selection and code ranges are explicit; full dataflow and verified function naming remain open.

The v0.11 development branch adds bounded external axis hypotheses from imported same-function references, address-based storage grouping and ambiguity handling. Verified lookup roles and real-ECU axis accuracy remain open.

ECU Studio AI is now the functional comparison target for the analysis SDK. The [parity matrix](https://github.com/PCTestAdmin/ECU-Map-Core/blob/feature/competition-selection-v0.25/docs/STUDIO_PARITY.md) distinguishes independent partial implementations from missing capabilities. v0.12 adds unanchored surface hypotheses and conservative sister-version name transfer. Actual parity has not been demonstrated.

The v0.13 branch combines the independent detection stages and adds selected legacy CPU address patterns. A separate local ECU Studio reference tool and [strict parity gate](https://github.com/PCTestAdmin/ECU-Map-Core/blob/feature/competition-selection-v0.25/docs/PARITY_GATE.md) define the comparison workflow. Independent parity has not been demonstrated; using the external reference backend is not a substitute.

v0.14 adds CPU signature hypotheses, byte-region context and an optional 30-profile mixed-width record catalog. CPU identity, calibration regions and full independent parity remain unverified.

v0.15 adds independent packed CSV, XML XDF and direct RomRaider reader subsets and affine raw/physical decoding. Full definition parity and independent real-data recognition parity are not established.

v0.16 adds local TriCore register and call provenance plus geometry recovery from explicit reviewed lookup conventions. Automatic routine roles, branch-aware dataflow and real-image parity remain unverified.

v0.17 adds a vectorized inline candidate-key scanner with an expanded generic layout catalog and a local validation protocol. Wider candidate coverage does not imply reliable map selection. Private benchmark results remain local. No production dependency on ECU Studio AI.

v0.18 adds optional local candidate ranking with portable numeric tree models, selectable thresholds and explicit rejected keys. Reference agreement is not calibrated probability or complete detection coverage. No private model or benchmark results are published.

v0.19 adds opt-in support for constant payloads and repeated monotone axes, and an expanded local ranker training mode. Higher candidate coverage is not evidence of full detection or naming accuracy. No private measurements or weights are published.

v0.20 adds a 66-profile broad catalog, optional contextual ranker and separate exact-context reference transfer for related images. Independent coverage, selection precision and functional naming must be assessed separately. No private measurements or weights are published.

v0.21 uses the actual pinned ECU Studio scanner through the primary public SDK and local JSON command. The recognition path requires a separately installed upstream package; no changes to ECU Studio AI itself. See [installation and GPL licensing](https://github.com/PCTestAdmin/ECU-Map-Core/blob/feature/competition-selection-v0.25/docs/STUDIO_BACKEND.md). Real-firmware accuracy has not yet been measured for this integration.

v0.22 adds optional hybrid recognition: the actual Studio scanner plus independent inline discovery and a separately trained local source-aware ranker. Exact typed payload agreement is not functional verification. No private measurements or weights are published.

v0.23 adds separate anchored reference transfer for related software revisions. It requires a reviewed source definition and does not increase autonomous detection accuracy by itself. No private benchmark results are published.

v0.24 adds a separate blind constant-cell storage inventory and optional local ranker. Candidate intervals retain unresolved dimensions, cell types and byte orders. Existing hybrid decisions are not overwritten. No private results or learned parameters are published.

v0.25 adds an optional 68-feature header-aware hybrid ranker and global competition selection. Raw discovery remains unchanged; scores and preferred intervals do not verify map functions or exclude valid overlaps. Private models and measurements are not published.

v0.25 adds an optional structure-aware hybrid model and non-overlapping primary review list with retained competing alternatives. Raw discovery remains unchanged. No private benchmark results or trained weights are published.

v0.25 adds an axis-aware hybrid feature schema and weighted hard-nonmatch training, plus optional conflict selection. It improves candidate evaluation rather than claiming new raw discovery coverage. No private measurements or model parameters are published.

**Data privacy:** never commit real firmware, reference definitions,
extracted training data, private reference indices or learned weights.
No pretrained model is shipped. Keep private artifacts outside Git.

---

## Baseline documentation (main, v0.1.0)

A local, headless, read-only library for host applications such as calibration
workbenches. No GUI, cloud service, LLM, or ECU Studio dependency.
The eventual product is an embeddable discovery and classification engine,
not another calibration editor.

## Integration

Python 3.10+, no runtime dependencies.

    python -m pip install .

    from ecu_map_core import scan, ScanConfig
    from pathlib import Path

    result = scan(Path("original.bin").read_bytes(), ScanConfig())
    for candidate in result.candidates:
        print(candidate.data_offset, candidate.shape, candidate.label)

For a C++, C# or Delphi host, prototype integration via a local subprocess:

    python -m ecu_map_core original.bin

Stdout is a versioned JSON object; errors go to stderr and exit code 2.
Run in a worker process, never on the UI thread. File offsets are zero-based
byte offsets, not ECU addresses. A future native C ABI/DLL would remove
the Python runtime requirement. There is no implemented WinOLS plugin,
vendor agreement, or verified WinOLS import interface yet.

## What v0.1 actually does

- Scans raw binary data for one explicit layout: uint16 X/Y dimensions,
  ascending inline X and Y axes, then uint16 row-major values.
- Supports little and big endian, bounded scan ranges, and alignment options.
- Reports offsets for header, axes and payload, raw values, evidence, and a
  smoothness heuristic. This heuristic is NOT a probability.
- Includes a trainable supervised nearest-centroid classifier for verified
  labels, with out-of-distribution distance and ambiguity rejection.
- Leaves unknown physical units, scaling, ECU family and map meaning unknown.
  A learned label is a hypothesis, not a verified function.
- Does not alter firmware, connect to vehicles, tune or flash anything.

This is a deliberately limited reference implementation, not a replacement
for the existing ECU Studio analyzers. It cannot discover arbitrary layouts,
shared axes, signed data, floating-point maps, constant maps or maps without
dimension headers. False positives and false negatives remain possible.

## Training

Supply verified Candidate objects and labels from correctly matched,
lawfully usable BIN/A2L pairs or expert annotation. Minimum two examples per
class and two classes for the baseline; this is only a mathematical minimum,
not a sufficient production dataset.

    from ecu_map_core import FeatureModel
    import json

    # verified_examples is an iterable of (Candidate, verified_label)
    model = FeatureModel.fit(verified_examples)
    with open("model.json", "w", encoding="utf-8") as f:
        json.dump(model.to_dict(), f)

    result = scan(raw_binary, model=model)

Do not train on automatically inferred labels without human validation.
Do not upload proprietary firmware or DAMOS/A2L to the repository.
Training thresholds must be calibrated on validation data, then evaluated
on software families not used for training. No pretrained weights or real
ECU accuracy claims are included.

## Test

    python -m pip install -e .
    python -m unittest discover -s tests -v

Tests use artificial binary records, not OEM firmware. Passing them only
validates the supported format and model mechanics.

## Roadmap and acceptance gates

1. Import verified A2L metadata, with firmware identity and address mapping.
2. Layout adapters: 8/16/32-bit, signed, float, 1D/2D tables, shared axes,
   indirect pointers and ECU-specific layouts.
3. Code evidence: architecture-specific disassembly and cross-references.
4. Train detection and semantic classification independently; compare against
   a deterministic baseline and include hard negative examples.
5. Add a knowledge graph for axis units, physical relationships, function
   groups, scaling hypotheses and conflicting evidence.
6. Benchmark against held-out software builds and ECU families; report
   exact offset/dimension precision, recall, class metrics, unknown rejection
   and runtime, with separate structural/semantic verification.
7. Stabilize schema and native ABI, package signed Windows DLL and Linux
   shared library, supply reference host adapters and compatibility tests.

This standalone repository does not yet specify a distribution license.
The initial code was also published on a branch of ECU Studio AI, a GPL-3.0
repository; review copyright and any existing license obligations before
commercial distribution. No OEM firmware or proprietary training data is included.
