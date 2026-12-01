# ECU Map Core

**Headless ECU calibration recognition SDK for third-party applications.**

![Development version](https://img.shields.io/badge/development-v0.32.0-blue)
![Python](https://img.shields.io/badge/Python-3.10%2B-blue)
![Execution](https://img.shields.io/badge/execution-local%20%26%20offline-green)
![Access](https://img.shields.io/badge/firmware-read--only-green)

ECU Map Core is a local, embeddable SDK for discovering and analyzing ECU
calibration maps, curves and axes. It combines the original ECU Studio AI
recognition engine with independent binary analysis and locally trained
machine learning.

Designed for integration into other applications, not as another calibration
editor. No GUI, cloud AI service, firmware modification or flashing.

## Project status

| | Version | Source |
| --- | --- | --- |
| Active development | **v0.32.0** | [Development branch](https://github.com/PCTestAdmin/ECU-Map-Core/tree/develop) |
| Default branch | v0.1.0 | Early independent prototype on `main` |

The v0.26 development implementation passed both
[SDK tests](https://github.com/PCTestAdmin/ECU-Map-Core/actions/runs/46454284051)
and [ECU Studio integration tests](https://github.com/PCTestAdmin/ECU-Map-Core/actions/runs/46454284025).
The v0.29 development version passed both SDK and upstream integration CI. v0.30 passed both CI suites. v0.32 adds a separately ranked pre-fusion code-descriptor path for autonomous code-only discoveries. Both the SDK and upstream integration CI suites passed for the current development commit. It is not merged into `main` or released for production use.
The current SDK features below refer to `develop`, the permanent active development branch. Previous feature branches and pull requests are retained as development history.

**[Read the current SDK documentation and installation guide](https://github.com/PCTestAdmin/ECU-Map-Core/blob/develop/README.md)**

## Recognition capabilities

| Feature | Description |
| --- | --- |
| Original recognition engine | Direct use of the reviewed ECU Studio AI core |
| Family-aware detection | Content-based reference selection and locally learned inline layout profiles |
| Hybrid discovery | Combines original results with independent packed-layout detection |
| Local AI ranking | Optional local tree ensemble combining 60, 76 and 88-feature views of the same blind candidate population |
| Special-record recovery | Flat-axis records, Float32 curves and bracketed layout hypotheses |
| Constant storage | Headerless repeated-cell intervals with alternative dimensions |
| Code and axis evidence | Experimental code references, lookup arguments, axis associations and separately ranked pre-fusion descriptors |
| Reference-assisted matching | Graded source inventory, unique full-record templates and local landmark alignment with axis evidence |
| File formats | BIN, Intel HEX, Motorola S-record; documented definition-format subsets |

Recognition returns hypotheses, not certified calibration definitions.
External-axis recovery, autonomous function naming and physical scaling
remain incomplete.

## How it works

```mermaid
flowchart TD
    A["ECU firmware"] --> B["Original ECU Studio recognition"]
    A --> C["Independent layout recognition"]
    B --> D["Typed candidate fusion"]
    C --> D
    D --> E["Optional locally trained AI ranking"]
    A --> F["Optional special-record and constant-storage evidence"]
    E --> G["SDK results"]
    F --> G
```

The SDK preserves candidate provenance, rejected candidates and alternatives.
Reference-assisted transfer is a separate mode, not a claim of autonomous
recognition accuracy.

## Get started

Use the **`develop` branch**, not the default v0.1 prototype:

```bash
git clone --branch develop https://github.com/PCTestAdmin/ECU-Map-Core.git
cd ECU-Map-Core
```

Follow the [headless installation guide](https://github.com/PCTestAdmin/ECU-Map-Core/blob/develop/docs/STUDIO_BACKEND.md)
to install the reviewed ECU Studio dependency in a local Python environment.

After installation, run the original recognition engine:

```python
from pathlib import Path
from ecu_map_core import recognize

firmware = Path("original.bin").read_bytes()
result = recognize(firmware, use_definitions=False)

for item in result["candidates"]:
    print(item["data_offset"], item["shape"], item["name"])
```

Or combine both recognition engines using `recognize_hybrid([(0, firmware)])`.
Local compatible trained models are optional and are not shipped.
A local JSON command, `ecu-map-recognize original.bin --blind`, is available
for the original engine. Native DLL and verified vendor integration are planned.

## Technical documentation

Latest addition: [ranked code descriptors](https://github.com/PCTestAdmin/ECU-Map-Core/blob/develop/docs/CODE_RANKING.md) — autonomous pre-fusion code candidates with separate local ranking.

[Reference template bank](https://github.com/PCTestAdmin/ECU-Map-Core/blob/develop/docs/TEMPLATE_BANK.md) — full-record matching with source naming evidence and explicit abstention.

| Guide | Purpose |
| --- | --- |
| [Current SDK README](https://github.com/PCTestAdmin/ECU-Map-Core/blob/develop/README.md) | Installation, APIs and architecture |
| [Original engine](https://github.com/PCTestAdmin/ECU-Map-Core/blob/develop/docs/STUDIO_BACKEND.md) | Setup, dependency and licensing |
| [Hybrid recognition](https://github.com/PCTestAdmin/ECU-Map-Core/blob/develop/docs/HYBRID_RECOGNITION.md) | Combined search and candidate provenance |
| [Axis-aware ranking](https://github.com/PCTestAdmin/ECU-Map-Core/blob/develop/docs/AXIS_AWARE_RANKING.md) | Local model training and selection |
| [Special-record recovery](https://github.com/PCTestAdmin/ECU-Map-Core/blob/develop/docs/SPECIAL_RECORD_RECOVERY.md) | Latest experimental coverage extension |
| [Reference transfer](https://github.com/PCTestAdmin/ECU-Map-Core/blob/develop/docs/ANCHOR_TRANSFER.md) | Separate reference-assisted mode |
| [All technical guides](https://github.com/PCTestAdmin/ECU-Map-Core/tree/develop/docs) | Code analysis, file formats, evaluation and more |

<details>
<summary>Development history and alternative research branches</summary>

| Milestone | Pull request |
| --- | --- |
| v0.21 – original ECU Studio backend | [#21](https://github.com/PCTestAdmin/ECU-Map-Core/pull/21) |
| v0.22 – combined hybrid recognition | [#23](https://github.com/PCTestAdmin/ECU-Map-Core/pull/23) |
| v0.23 – anchored reference transfer | [#24](https://github.com/PCTestAdmin/ECU-Map-Core/pull/24) |
| v0.24 – constant storage | [#25](https://github.com/PCTestAdmin/ECU-Map-Core/pull/25) |
| v0.25 – axis-aware ranking (ancestor of v0.26) | [#28](https://github.com/PCTestAdmin/ECU-Map-Core/pull/28) |
| v0.26 – special-record recovery | [#29](https://github.com/PCTestAdmin/ECU-Map-Core/pull/29) |
| v0.27 – reference template bank | [develop](https://github.com/PCTestAdmin/ECU-Map-Core/tree/develop) |
| v0.28 – linked map and axis recognition | [develop](https://github.com/PCTestAdmin/ECU-Map-Core/tree/develop) |
| v0.29 – graded reference intelligence library | [develop](https://github.com/PCTestAdmin/ECU-Map-Core/tree/develop) |
| v0.30 – family and code intelligence | [develop](https://github.com/PCTestAdmin/ECU-Map-Core/tree/develop) |
| v0.31 – multi-view hybrid ranking | [develop](https://github.com/PCTestAdmin/ECU-Map-Core/tree/develop) |
| v0.32 – ranked code descriptors | [develop](https://github.com/PCTestAdmin/ECU-Map-Core/tree/develop) |

The v0.25 [competition-selection](https://github.com/PCTestAdmin/ECU-Map-Core/pull/26)
and [record-context](https://github.com/PCTestAdmin/ECU-Map-Core/pull/27)
branches are alternative research proposals, not included in the v0.26 lineage.
Earlier milestones remain available in the
[complete pull request history](https://github.com/PCTestAdmin/ECU-Map-Core/pulls?q=is%3Apr).
The `main` source is still the v0.1 generic inline scanner and centroid model;
its original documentation is retained in Git history.

</details>

## Roadmap

- Improve code-driven map and external-axis recovery.
- Increase autonomous detection quality and functional naming.
- Validate on independent ECU families, with reproducible local benchmarks.
- Stabilize the SDK interface and add native ABI / DLL and host integrations.

## Privacy and licensing

Firmware, reference definitions, private extracted data, trained weights and
benchmark results stay outside Git. CI uses synthetic inputs; passing tests
does not establish real-world detection accuracy.

The development recognition backend uses ECU Studio AI 1.21.0-rc2 as a
separately installed GPL-3.0-only dependency. ECU Map Core is licensed under the GNU General Public License, version 3 only
([GPL-3.0-only](LICENSE)). See [NOTICE](NOTICE) for upstream attribution.
Review applicable license obligations and third-party rights before distributing
a combined SDK or integrating it into proprietary software.

ECU Studio AI itself is not modified by this project.
