<div align="center">

<img src="docs/assets/ecu-map-core.svg" alt="ECU Map Core — calibration discovery and intelligence" width="100%">

**Discover. Understand. Reuse.**

A local, read-only Python SDK for ECU calibration recognition and intelligent function naming.

[![Develop](https://img.shields.io/badge/develop-v0.40.0-38bdf8?style=flat-square)](https://github.com/PCTestAdmin/ECU-Map-Core/tree/develop)
[![SDK tests](https://github.com/PCTestAdmin/ECU-Map-Core/actions/workflows/tests.yml/badge.svg?branch=develop)](https://github.com/PCTestAdmin/ECU-Map-Core/actions/workflows/tests.yml)
[![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?style=flat-square&logo=python&logoColor=white)](https://www.python.org/)
[![License](https://img.shields.io/badge/license-GPL--3.0--only-16a34a?style=flat-square)](LICENSE)
[![Local](https://img.shields.io/badge/runtime-offline-0d9488?style=flat-square)](#privacy--license)

[**Get started**](#quick-start) &nbsp;·&nbsp; [Architecture](#architecture) &nbsp;·&nbsp; [Features](#capabilities) &nbsp;·&nbsp; [Benchmarks](#benchmarks) &nbsp;·&nbsp; [Documentation](#documentation)

</div>

> [!IMPORTANT]
> **Active development is on [`develop`](https://github.com/PCTestAdmin/ECU-Map-Core/tree/develop).** The default branch `main` still contains the original v0.1 prototype. The capabilities below describe the v0.40 development SDK, not a production release. Follow the branch-specific installation steps.

## Capabilities

| Discover | Understand | Reuse |
| :--- | :--- | :--- |
| Hybrid recognition: ECU Studio AI + independent binary scanning | Locally trained topology and graph-context naming | Persistent SQLite knowledge base |
| Mixed-width inline layouts, curves and axis hypotheses | Shared axes, table neighborhoods and code-routine evidence | Exact and adaptive reference retrieval |
| Special layouts, constant storage and pre-fusion code descriptors | Auditable fusion, alternatives and abstention | Changed/resized surfaces and related-image ranking |
| Raw BIN, Intel HEX, Motorola S-record | Supported A2L, XDF, CSV and RomRaider subsets | Review queue and lineage-separated evaluation |

**New in v0.40:** bounded vectorized knowledge retrieval, native-knot validation for local anomalies, and independent reference-assisted recovery of contiguous axis records even without count headers.

## Quick start

**1 · Install the development SDK** (Python 3.10+ and Git).

```bash
git clone --branch develop https://github.com/PCTestAdmin/ECU-Map-Core.git
cd ECU-Map-Core
python -m venv .venv
```

Activate the environment: `source .venv/bin/activate` (Linux/macOS) or `.venv\Scripts\activate` (Windows Command Prompt).

```bash
python -m pip install ".[learning,code,definitions,headless]"
python -m pip install --no-deps "ecu-studio-ai @ git+https://github.com/PCTestAdmin/ECU-Studio-AI.git@0df29ee6360f2efdfd195a058966ae7586e4c29c"
```

The pinned Studio engine is separately installed for original/hybrid recognition; no GUI is launched. The standalone SDK has no mandatory third-party runtime dependency. See the [backend guide](https://github.com/PCTestAdmin/ECU-Map-Core/blob/develop/docs/STUDIO_BACKEND.md).

**2 · Discover candidate maps**

```python
from pathlib import Path
from ecu_map_core import recognize_hybrid

firmware = Path("original.bin").read_bytes()
segments = [(0, firmware)]
result = recognize_hybrid(segments)

for candidate in result["candidates"]:
    print(candidate["address"], candidate["shape"], candidate["datatype"])
```

For sparse inputs, supply actual mapped segments and never concatenate address gaps. Without a local ranking model, the hybrid result is a raw candidate union, not a curated map list.

**3 · Integrate with a host application**

```bash
ecu-map-recognize original.bin --blind
```

The command returns versioned JSON from the original Studio backend. A C#, C++, Delphi or other host can invoke it locally. Native C ABI/DLL and verified vendor integration are not implemented yet.

<details>
<summary><b>Use the original recognition engine directly</b></summary>

```python
from ecu_map_core import recognize

result = recognize(firmware, use_definitions=False)
for candidate in result["candidates"]:
    print(candidate["data_offset"], candidate["shape"], candidate["name"])
```

Original raw-BIN offsets differ from hybrid mapped addresses. Enable upstream definitions explicitly when reference-assisted results are desired.

</details>

## Architecture

```mermaid
flowchart LR
    F["Firmware / mapped bytes"] --> S["Studio engine"]
    F --> B["Independent discovery"]
    S --> T["Typed candidate fusion"]
    B --> T
    T --> R["Optional ranking"]
    R --> N["Function naming"]
    F --> C["Code + axis context"]
    C --> N
    K[("Local reviewed knowledge")] --> N
    K --> A["Adaptive retrieval"]
    A --> N
    N --> O["Traceable hypotheses"]
    O --> H["Human review"]
    H -. "Explicitly reviewed only" .-> K
    classDef input fill:#17334a,color:#e7f5ff,stroke:#4aa7d0
    classDef store fill:#123e36,color:#d6ffed,stroke:#41bb91
    classDef output fill:#163f50,color:#e7faff,stroke:#4aa7d0
    class F,S,B input
    class K store
    class O,H output
```

Blind discovery and reference-assisted recovery stay separate. Names, geometry, axes and scaling are hypotheses unless independently reviewed. A score is not a calibrated probability.

## Local knowledge & learning

```python
from ecu_map_core import KnowledgeBase

# Use a private directory that already exists.
with KnowledgeBase("private/knowledge.sqlite3", create=True) as kb:
    # First ingest independently reviewed layouts using kb.ingest_reviewed(...).
    index = kb.similarity_index(profile="hybrid-v1")
    similar = index.scan(segments, result, group="reviewed-lineage")
    related = index.rank_images(segments, result)
    recovered = index.discover_axis_anchors(
        segments, group="reviewed-lineage", storage_order="ROW_DIR"
    )
```

The group, profile and map storage order must be independently established; the example is an API pattern, not a supplied trained dataset. Empty knowledge returns no reference matches. No model or private database is shipped. Rebuild snapshots after review changes.

## Benchmarks

**Verified v0.40 development commit** — [SDK matrix](https://github.com/PCTestAdmin/ECU-Map-Core/actions/runs/46736277557) · [Studio integration](https://github.com/PCTestAdmin/ECU-Map-Core/actions/runs/46736278021) · [offline wheel audit](https://github.com/PCTestAdmin/ECU-Map-Core/actions/runs/46736279157).

| Validation | Earlier method | Improved method |
| :--- | ---: | ---: |
| Synthetic topology + context naming (v0.36) | 0 / 24 | 24 / 24 |
| Synthetic changed/resized surfaces (v0.39) | 0 / 18 exact | 18 / 18 adaptive |
| Synthetic incompatible surfaces (v0.39) | — | 6 / 6 abstained |
| SDK regression suite (v0.40) | 237 | **239 passed** |
| Knowledge search · 4,096 entries, 8 queries | 1.911 s scalar | **0.221 s batched** |

**8.65× search speedup · matching decisions and ranked alternatives in the benchmark.** Median of three runs on Linux Python 3.10; index construction 1.46 s, excluded from query timing. [Benchmark log](https://github.com/PCTestAdmin/ECU-Map-Core/actions/runs/46736260953/job/142960843359).

These are deliberately constructed tests, not independent OEM ECU recognition rates, production guarantees or head-to-head competitor measurements. For the latest v0.40 results, see the [current CI](https://github.com/PCTestAdmin/ECU-Map-Core/actions?query=branch%3Adevelop).

<details>
<summary><b>Run local regression tests</b></summary>

```bash
python -m pip install -e ".[learning,code,definitions]"
python -m unittest discover -s tests -v
python tools/profile_knowledge_search.py
```

Run `python tests/integration_studio_reference.py` after installing the pinned Studio backend. Use reviewed, disjoint ECU lineage groups for real-data validation; partial inventories cannot establish all false positives.

</details>

## Documentation

| Guide | What it covers |
| :--- | :--- |
| [SDK & installation](https://github.com/PCTestAdmin/ECU-Map-Core/blob/develop/docs/SDK.md) | API contract and host integration |
| [Hybrid recognition](https://github.com/PCTestAdmin/ECU-Map-Core/blob/develop/docs/HYBRID_RECOGNITION.md) | Discovery, typed provenance and local ranking |
| [Code descriptors](https://github.com/PCTestAdmin/ECU-Map-Core/blob/develop/docs/CODE_RANKING.md) | Pre-fusion TriCore evidence and ranking |
| [Reference intelligence](https://github.com/PCTestAdmin/ECU-Map-Core/blob/develop/docs/REFERENCE_LIBRARY.md) | Local templates, landmarks and assisted transfer |
| [Function naming](https://github.com/PCTestAdmin/ECU-Map-Core/blob/develop/docs/FUNCTION_FUSION.md) | Learned views, conflicts and evaluation |
| [Knowledge base](https://github.com/PCTestAdmin/ECU-Map-Core/blob/develop/docs/KNOWLEDGE_BASE.md) | Review, storage, retrieval and local training |
| [Definition formats](https://github.com/PCTestAdmin/ECU-Map-Core/blob/develop/docs/DEFINITIONS.md) | Supported XML/CSV subsets and scaling |
| [Release gate](https://github.com/PCTestAdmin/ECU-Map-Core/blob/develop/docs/RELEASE_GATE.md) | Dependency locks, wheel inventory and licensing |

[**Browse all technical guides →**](https://github.com/PCTestAdmin/ECU-Map-Core/tree/develop/docs)

## Roadmap

| Focus | Next work |
| :--- | :--- |
| Recognition | Deeper code/data-flow recovery and headerless layouts |
| Naming | Distinguish similar surfaces using independent technical context |
| Evaluation | Reviewed real ECU families and reproducible local holdouts |
| Integration | Stable SDK contracts, native ABI and host tests |

## Privacy & license

Local execution, read-only firmware access. Keep proprietary firmware, definitions, databases, fingerprints, model weights and evaluation outputs outside Git. SQLite knowledge files are not encrypted.

ECU Map Core is licensed under [GPL-3.0-only](LICENSE); see [NOTICE](NOTICE). The Studio backend has its own GPL-3.0-only license and upstream attributions. Combined redistribution remains subject to [issue #37](https://github.com/PCTestAdmin/ECU-Map-Core/issues/37). No production release is authorized by this page.

<div align="center">

[ECU Studio AI](https://github.com/PCTestAdmin/ECU-Studio-AI) · [Issues](https://github.com/PCTestAdmin/ECU-Map-Core/issues) · [Development PR #30](https://github.com/PCTestAdmin/ECU-Map-Core/pull/30)

</div>
