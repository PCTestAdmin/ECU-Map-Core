# ECU Map Core SDK — v0.6.0 (experimental)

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

## Extended layout discovery (v0.2)

The original scan() function and its v1 JSON/model format remain available.
Use scan_layouts() to enumerate explicitly selected v2 layout hypotheses:

    from ecu_map_core import PROFILES, scan_layouts

    result = scan_layouts(raw_binary, [
        PROFILES["u16_counts_inline_xy_u16"],
        PROFILES["u16_counts_inline_xy_s16"],
    ])
    print(result.to_dict())

For a host using the subprocess adapter:

    python -m ecu_map_core original.bin --layout u16_counts_inline_xy_s16

Built-in profiles:

| Profile | Layout |
| --- | --- |
| u16_counts_inline_xy_u16 | uint16 table |
| u8_counts_inline_xy_u8 | uint8 table |
| u16_counts_inline_xy_s16 | signed int16 values |
| u16_counts_inline_sxy_s32 | signed int16 axes, int32 values |
| u16_counts_inline_xy_f32 | float32 values |
| u16_count_inline_x_u16 | uint16 curve |
| u16_count_inline_x_s16 | signed int16 curve |

Custom LayoutSpec objects allow independent count, X, Y and payload types
(including uint32). These are hypothetical generic record layouts, not
verified Bosch or other OEM layouts. All fields share byte order.
Descending axes and constant payloads are opt-in. NaN/infinity is rejected.
Overlapping hypotheses remain separate; their structural score is a
smoothness heuristic, not a confidence probability. Version 2 returns
explicit candidate/attempt limit status. Select only relevant profiles
to control false positives and runtime. v2 has no semantic classifier yet;
the v1 model is intentionally not reused for incompatible feature types.

## What v0.1 still does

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
for the existing ECU Studio analyzers. The legacy v1 scanner cannot discover arbitrary layouts,
shared axes, signed data, floating-point maps, constant maps or maps without
dimension headers. The v2 engine adds explicit profiles but does not infer
shared axes, pointers, padding, or headerless tables. False positives and false negatives remain possible.

## Local reference ingestion (v0.3)

The reference pipeline accepts matched Intel HEX and A2L inputs, validates
the software identity and extracts supported inline and shared-axis records
as raw training examples. It intentionally does not infer physical units
or train semantic labels automatically. See
[reference ingestion and data privacy](docs/REFERENCE_INGESTION.md).

## Local neural learning (v0.4)

Experimental MLP scoring of selected payload windows, with exact duplicate
exclusion and explicit invalid-test detection. See
[learning pipeline](docs/LEARNING.md). No pretrained weights are included.
The original v1 model and v2 scanner remain unchanged.

## Motorola S-record support (v0.5.0)

The reference and learning pipelines now detect Intel HEX or Motorola S-record
input automatically. Software identity checks remain mandatory. See the
[reference ingestion documentation](docs/REFERENCE_INGESTION.md).

## Mixed learning and candidate search (v0.5)

Learn from supported inline and external-axis payloads, then enumerate and
rank numeric windows without A2L. See [candidate search](docs/CANDIDATE_SEARCH.md).
The experimental search does not yet determine axes, physical meaning or exact
map dimensions, and the model is trained locally; no weights are shipped.

## Semantic grouping and local reference identification (v0.6)

Experimental reference-name suggestions based on exact typed content and a
separate, trainable numeric topic classifier with abstention. These require
decoded candidates; neither proves exact map function. See
[semantic engine](docs/SEMANTIC.md). No private labels or weights are shipped.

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
