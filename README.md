# ECU Map Core

**Open-source calibration recognition SDK for electronic control units.**

[![Build](https://github.com/PCTestAdmin/ECU-Map-Core/actions/workflows/tests.yml/badge.svg?branch=main)](https://github.com/PCTestAdmin/ECU-Map-Core/actions/workflows/tests.yml)
[![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB)](https://www.python.org/)
[![License](https://img.shields.io/badge/License-GPL--3.0--only-blue)](LICENSE)

ECU Map Core is a local, read-only library for discovering calibration maps and curves in firmware, interpreting supported reference definitions, and proposing function names using binary structure, code evidence and reviewed calibration knowledge.

It is designed as an embeddable recognition engine for engineering applications, with a Python API and a JSON command-line interface. Recognition and model training run locally.

[Documentation](https://github.com/PCTestAdmin/ECU-Map-Core/tree/main/docs) · [API reference](https://github.com/PCTestAdmin/ECU-Map-Core/blob/main/docs/SDK.md) · [Development](https://github.com/PCTestAdmin/ECU-Map-Core/tree/main) · [Issues](https://github.com/PCTestAdmin/ECU-Map-Core/issues)

## Project status

The **`main`** branch contains the current experimental SDK (v0.53.0). Interfaces and recognition methods remain experimental; no production release has been published.

## Features

- **Binary discovery.** Independent typed layout scanning combined with the separately installed [ECU Studio AI](https://github.com/PCTestAdmin/ECU-Studio-AI) recognition engine. Supports mixed-width records, maps, curves, constant storage and alternative geometries. Reviewed layout catalogs provide narrow and expanded geometry searches, with bounded monotone-axis caching and locally trained staged candidate selection.
- **Code and axis analysis.** Experimental TriCore descriptors, sparse mapped lookup and local call-result provenance, shared-axis relationships, direct-pointer and headerless external-axis hypotheses, candidate neighborhoods and optional local ranking.
- **Reference intelligence.** Supported A2L, XDF, RomRaider and CSV subsets, landmark alignment, adaptive record transfer, neighborhood-based external-axis relocation, multi-source conflict handling and headerless axis-anchor recovery and multi-record gap reconstruction without count headers, including opt-in recovery with missing payload anchors.
- **Precision-first hybrid selection.** Local hard-nonmatch training, separate calibration, bounded novel candidates, competing-layout abstention and population-shift checks. Raw discovery remains opt-in.
- **Function naming.** Locally trained topology and graph-context models, evidence fusion and explicit abstention on conflicting proposals.
- **Calibration knowledge.** Local SQLite storage for reviewed records, vectorized similarity retrieval across different table sizes and scale-independent shape review, related-image ranking and review prioritization.

Raw BIN, Intel HEX and Motorola S-record inputs are supported by the corresponding discovery and ingestion APIs. Sparse address spaces are preserved.

## Installation

Python 3.10 or later and Git are required. Create and activate a virtual environment before installing the development version.

```sh
git clone https://github.com/PCTestAdmin/ECU-Map-Core.git
cd ECU-Map-Core
python -m venv .venv
```

Activate with `source .venv/bin/activate` on Linux/macOS, or `.venv\Scripts\activate` in Windows Command Prompt.

```sh
python -m pip install ".[learning,code,definitions,headless]"
```

The independent SDK has no mandatory third-party runtime dependencies. The command above installs the optional numerical, learning and definition support. For the original Studio engine and hybrid recognition, also install the pinned Studio backend:

```sh
python -m pip install --no-deps "ecu-studio-ai @ git+https://github.com/PCTestAdmin/ECU-Studio-AI.git@e3ad456416785aa2d9fbaf368428bd6146567b48"
```

See the [backend installation guide](https://github.com/PCTestAdmin/ECU-Map-Core/blob/main/docs/STUDIO_BACKEND.md) for runtime requirements and the offline setup.

## Usage

For independent mapped-image recognition with optional reference and code evidence, use `recognize_unified(segments)` (see the [SDK guide](docs/SDK.md)).

Optional v0.53 [Recognition Intelligence](docs/RECOGNITION_INTELLIGENCE.md) adds seven cooperating evidence channels for axis fingerprints, competing shapes, surface geometry, reviewed cross-version learning, negative examples, affine scaling and ensemble review. v0.53 adds bounded cross-resolution matching, independent counted-layout recovery of alternatives and overlapping-payload competition.

Discover map and curve candidates in a local firmware image:

```python
from pathlib import Path
from ecu_map_core import recognize_hybrid

segments = [(0, Path("firmware.bin").read_bytes())]
result = recognize_hybrid(segments)

for candidate in result["candidates"]:
    print(candidate["address"], candidate["shape"], candidate["datatype"])
```

Without a calibrated local policy, the default hybrid API retains supported packed Studio hypotheses and skips the broad inline search. Use `selection="raw"` explicitly for the unranked candidate union. A calibrated policy can promote bounded novel candidates; none of these modes certifies map functions. Supply actual mapped segments for sparse inputs rather than concatenating gaps.

The command-line interface exposes the original Studio engine as versioned JSON:

```sh
ecu-map-recognize firmware.bin --blind
```

Applications written in other languages can invoke this command in a local worker process. A native ABI is not yet available.

## Architecture

```mermaid
flowchart TD
    F[Firmware segments] --> B[Blind discovery]
    B --> R[Typed candidates and optional ranking]
    F --> C[Code and axis evidence]
    R --> N[Function naming]
    C --> N
    K[(Reviewed local knowledge)] --> A[Reference retrieval]
    A --> N
    N --> O[Auditable hypotheses]
    O --> H[Explicit review]
    H --> K
```

The SDK separates blind discovery from reference-assisted proposals. Typed candidate identity, evidence provenance, conflicting names and unresolved axes are preserved. Models produce hypotheses rather than verified functions; raw values are not automatically assigned physical units.

## Documentation

| Area | Guide |
| --- | --- |
| Integration | [SDK API](https://github.com/PCTestAdmin/ECU-Map-Core/blob/main/docs/SDK.md), [Studio backend](https://github.com/PCTestAdmin/ECU-Map-Core/blob/main/docs/STUDIO_BACKEND.md) |
| Recognition | [Hybrid discovery](https://github.com/PCTestAdmin/ECU-Map-Core/blob/main/docs/HYBRID_RECOGNITION.md), [multi-view ranking](https://github.com/PCTestAdmin/ECU-Map-Core/blob/main/docs/MULTIVIEW_RANKING.md) |
| Code evidence | [Code descriptors](https://github.com/PCTestAdmin/ECU-Map-Core/blob/main/docs/CODE_RANKING.md), [external axes](https://github.com/PCTestAdmin/ECU-Map-Core/blob/main/docs/AXIS_INTELLIGENCE.md) |
| References | [Reference ingestion](https://github.com/PCTestAdmin/ECU-Map-Core/blob/main/docs/REFERENCE_INGESTION.md), [reference library](https://github.com/PCTestAdmin/ECU-Map-Core/blob/main/docs/REFERENCE_LIBRARY.md), [definition formats](https://github.com/PCTestAdmin/ECU-Map-Core/blob/main/docs/DEFINITIONS.md) |
| Machine learning | [Function naming](https://github.com/PCTestAdmin/ECU-Map-Core/blob/main/docs/FUNCTION_FUSION.md), [knowledge base](https://github.com/PCTestAdmin/ECU-Map-Core/blob/main/docs/KNOWLEDGE_BASE.md) |
| Distribution | [Release gate](https://github.com/PCTestAdmin/ECU-Map-Core/blob/main/docs/RELEASE_GATE.md) |

## Testing

The regression suite runs on Linux and Windows with Python 3.10 and 3.13. Separate workflows test the pinned Studio integration and an offline installation with hash-locked Linux and Windows runtimes and SDK wheel inventory check.

```sh
python -m pip install -e ".[learning,code,definitions]"
python -m unittest discover -s tests -v
python tools/profile_knowledge_search.py
```

The public test suite uses synthetic fixtures. The [v0.40 retrieval benchmark](https://github.com/PCTestAdmin/ECU-Map-Core/actions/runs/46736260953/job/142960843359) measured an 8.65× query-time improvement for 4,096 generated knowledge entries and eight queries, with matching decisions and ranked alternatives. Index construction is excluded from that measurement. This is not a real-world recognition accuracy claim.

## Contributing

Use `main` as the base branch. Include a reproducible synthetic regression test for recognition and parsing changes. Keep blind and assisted metrics separate, document input limits and preserve evidence when the result is ambiguous.

Never include proprietary firmware, private definitions, extracted calibration data, knowledge databases, model weights or private evaluation outputs in issues, pull requests or commits. SQLite knowledge files are not encrypted.

## License

ECU Map Core is distributed under the [GNU General Public License, version 3 only](LICENSE). See [NOTICE](NOTICE) for attribution and the [distribution requirements](https://github.com/PCTestAdmin/ECU-Map-Core/blob/main/docs/RELEASE_GATE.md) for separately installed components. Combined distribution remains subject to review.
