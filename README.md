# ECU Map Core SDK — v0.1.0 (experimental)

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
