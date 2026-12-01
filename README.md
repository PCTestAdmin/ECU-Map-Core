# ECU Map Core

**Headless ECU calibration recognition SDK for third-party applications.**

![Development version](https://img.shields.io/badge/development-v0.39.0-blue)
![Python](https://img.shields.io/badge/Python-3.10%2B-blue)
![Execution](https://img.shields.io/badge/execution-local%20%26%20offline-green)
![Access](https://img.shields.io/badge/firmware-read--only-green)

ECU Map Core discovers calibration maps, curves and axis hypotheses in ECU
firmware. It combines the original ECU Studio AI recognition engine with
independent binary analysis and locally trained machine learning.

The project is a reusable SDK, not a calibration editor, GUI, chatbot or
flashing tool. It is developed separately from ECU Studio AI.

> **Development status:** `develop` is the permanent active development branch. v0.39.0 is experimental, not a production release or certified real-ECU accuracy result. The SDK and ECU Studio integration workflows passed for the [v0.32 development commit](https://github.com/PCTestAdmin/ECU-Map-Core/commit/a5037efd31734b0a9b18f18da9e7cb5371ca996b). The v0.39 knowledge retrieval experiment requires fresh CI. Use `develop` for the latest development version.

## What it does

| Capability | Implementation |
| --- | --- |
| Map and curve discovery | Original ECU Studio scanner plus independent packed-layout search |
| Data types and geometry | Signed/unsigned 8-, 16- and 32-bit values, Float32, mixed axis types; layout-dependent |
| Family-aware detection | Content-defined reference routing, relative count/axis-edge profiles and repeated template evidence |
| Candidate ranking | Optional local tree models, including 60/76/88-feature multi-view ensemble with score disagreement |
| Special-record recovery | Bounded flat axes, Float32 curves and single records between neighboring record hypotheses |
| Constant storage | Headerless repeated-cell intervals with alternative geometries |
| Code evidence | Architecture hypotheses, static references, bounded TriCore flow, pre-fusion descriptors and optional local code ranking |
| Reference-assisted recognition | Graded source inventory, unique templates and local landmark alignment; conflicts preserved |
| File and definition formats | Raw BIN, local Intel HEX / Motorola S-record parsers; supported A2L, CSV, XDF and RomRaider subsets |
| Physical interpretation | Supported reference-backed affine conversions; no invented scaling |

External-axis association, automatic functional naming and arbitrary headerless
geometry remain experimental. A candidate is not a verified calibration map.

## Architecture

```mermaid
flowchart TD
    A["Host application / local SDK"] --> B["Firmware bytes or mapped segments"]
    B --> C["Original ECU Studio recognition"]
    B --> D["Independent packed-record discovery"]
    C --> E["Typed candidate fusion"]
    D --> E
    E --> F["Optional local ML ranking"]
    F --> G["Selected, rejected and unscored hypotheses"]
    B --> H["Optional special-record and constant-storage evidence"]
    G --> I["Structured results for host"]
    H --> I
    J["Reviewed source references"] --> K["Reference routing, family profiles and local reference library"]
    K --> I
```

The two recognition engines remain distinguishable. Fusion uses the payload
address, shape, data type and normalized byte order. The SDK preserves original
upstream observations and competing hypotheses. Optional evidence and assisted
reference results do not silently override the blind recognizer.

## Quick start

Requirements: Python 3.10+ and Git. Use a dedicated virtual environment.

```bash
git clone --branch develop https://github.com/PCTestAdmin/ECU-Map-Core.git
cd ECU-Map-Core
python -m venv .venv
```

Activate the environment (`.venv/Scripts/activate` on Windows Command Prompt
or `source .venv/bin/activate` on Linux/macOS), then install:

```bash
python -m pip install .
python -m pip install "numpy>=1.24,<3" "defusedxml>=0.7.1,<1"
python -m pip install --no-deps "ecu-studio-ai @ git+https://github.com/PCTestAdmin/ECU-Studio-AI.git@0df29ee6360f2efdfd195a058966ae7586e4c29c"
```

The last command installs the reviewed ECU Studio AI 1.21.0-rc2 source
revision. Only its headless recognition path is used; there is no GUI launch,
automatic runtime download or fallback. See [installation and licensing](docs/STUDIO_BACKEND.md).

### Original ECU Studio recognition

```python
from pathlib import Path
from ecu_map_core import recognize

firmware = Path("original.bin").read_bytes()
result = recognize(firmware, use_definitions=False)

for item in result["candidates"]:
    print(item["data_offset"], item["shape"], item["name"])
```

Set `use_definitions=True` to allow the upstream bundled definitions
(the upstream default). Names, axes and scaling retain their original
provenance and are not independently verified.

### Hybrid recognition and local AI

```python
from ecu_map_core import recognize_hybrid, special_record_evidence

segments = [(0, firmware)]  # Explicit base address and original bytes
hybrid = recognize_hybrid(segments)
extra = special_record_evidence(segments, hybrid)
```

Without a model, hybrid recognition returns a raw candidate union, not
a curated map list. Extra record hypotheses are separate from that union.
To use the locally trained schema-5 model:

```python
import json

model = json.loads(Path("private_axis_model.json").read_text(encoding="utf-8"))
ranked = recognize_hybrid(segments, model=model, threshold=0.95)
```

A compatible model is required and is not included in the repository.
The threshold is an uncalibrated ranking score, not a probability.
Keep the discovery settings and segmentation consistent with model training.
See [hybrid recognition](docs/HYBRID_RECOGNITION.md) and
[axis-aware training](docs/AXIS_AWARE_RANKING.md).

For sparse firmware, pass real mapped segments rather than concatenating gaps.
Diagnostic FF-filled reconstruction is optional and is not recovered original data.

### Integration from other languages

```bash
ecu-map-recognize original.bin --blind
```

The command runs the original Studio backend and returns versioned JSON.
A host such as a C#, C++ or Delphi application can invoke it locally in a
worker process. There is no native C ABI, DLL or verified WinOLS integration
yet. Raw BIN results use file offsets; hybrid results use explicit mapped
addresses supplied by the caller.

## Recognition modes

| API | Use |
| --- | --- |
| `recognize()` | Original ECU Studio candidate list with native metadata |
| `recognize_hybrid()` | Combined blind search; optional schema-3, schema-5 or schema-8 local ranking |
| `special_record_evidence()` | Additional unranked rare-layout hypotheses |
| `constant_block_evidence()` | Separate repeated-cell storage evidence; optional schema-4 model |
| `recognize_family_evidence()` | Automatically routed family profiles and direct pre-fusion code evidence |
| `recognize_code_descriptors()` | Original TriCore call-descriptor hypotheses with sign alternatives |
| `recognize_code_ranked()` | Optional portable Extra-Trees ranking of the separate code-descriptor population |
| `ingest_reference_inventory()` | Expanded mapped source metadata with separate size/count evidence grades |
| `recognize_reference_library()` | Combined template and landmark name/axis hypotheses, selectable review mode |
| `transfer_linked_records()` | Reference-assisted payload, name and ordered axis-storage hypotheses |
| `search_reference_bank()` | Multi-image full-record search, source naming evidence and conflict rejection |
| `transfer_anchored_records()` | Reference-assisted relocation hypotheses, with reviewed source and lineage |
| `analyze()` / `analyze_full()` | Independent legacy and research pipelines |

## Documentation

| Topic | Guide |
| --- | --- |
| Setup and original engine | [Studio backend](docs/STUDIO_BACKEND.md) |
| Hybrid recognition and local training | [Multi-view ranking](docs/MULTIVIEW_RANKING.md) · [Hybrid recognition](docs/HYBRID_RECOGNITION.md) · [Axis-aware ranking](docs/AXIS_AWARE_RANKING.md) |
| Special layouts and headerless storage | [Special records](docs/SPECIAL_RECORD_RECOVERY.md) · [Constant storage](docs/CONSTANT_STORAGE.md) · [Vectorized discovery](docs/VECTORIZED_DISCOVERY.md) |
| Code-backed discovery | [Ranked code descriptors](docs/CODE_RANKING.md) · [Family intelligence](docs/FAMILY_INTELLIGENCE.md) |
| Reference-assisted recognition | [Reference intelligence library](docs/REFERENCE_LIBRARY.md) · [Linked map and axis transfer](docs/LINKED_TRANSFER.md) · [Template bank](docs/TEMPLATE_BANK.md) · [Anchored transfer](docs/ANCHOR_TRANSFER.md) · [Context ranking and transfer](docs/CONTEXT_RANKING.md) |
| Code intelligence and axes | [Static code evidence](docs/CODE_INTELLIGENCE.md) · [TriCore](docs/TRICORE.md) · [Lookup flow](docs/LOOKUP_FLOW.md) · [External axes](docs/AXIS_INTELLIGENCE.md) |
| Definition files and physical values | [Reference ingestion](docs/REFERENCE_INGESTION.md) · [Definition interoperability](docs/DEFINITIONS.md) · [SDK](docs/SDK.md) |
| Independent evaluation | [Parity gate](docs/PARITY_GATE.md) · [Capability comparison](docs/STUDIO_PARITY.md) |

## Reference-assisted naming

Use `search_reference_bank(target_segments, sources, hybrid=hybrid)` to find
unique source-record templates without target addresses and annotate existing
blind hypotheses. Cross-lineage matches provide name alternatives, not
assigned names; conflicting source names remain unresolved. Source images
and reviewed definitions must be supplied locally. See [template bank](docs/TEMPLATE_BANK.md).

The optional `transfer_linked_records()` path combines exact contextual
templates and unique bracketing anchors to locate payloads and independently
stored axes in a related image. It retains unresolved axes and conflicting
names; source lineage and reviewed axis metadata are required. See
[linked reference recognition](docs/LINKED_TRANSFER.md).

The v0.29 [reference intelligence library](docs/REFERENCE_LIBRARY.md) adds
count-prefixed external axis ingestion, explicitly graded source records,
and local matching between ordered unique landmarks. Combine exact templates
and local alignment via `recognize_reference_library()`, retaining source
name conflicts and unresolved axes. These are assisted hypotheses, not a
new autonomous accuracy claim.

## Family-aware recognition

Use `recognize_family_evidence(target_segments, sources, hybrid=hybrid)` to
route to a similar local source image, apply learned count/axis-edge layouts
and retain the actual Studio pre-fusion call descriptors. The extra evidence
is not silently scored by the old hybrid model. Reference similarity is not
lineage proof. See [family intelligence](docs/FAMILY_INTELLIGENCE.md).

## Multi-view ranking

The optional schema-8 ensemble combines three locally trained views of the
same blind hybrid candidate population: axis-aware features, typed record
recurrence and original-engine neighborhoods. Individual scores and their
disagreement can be returned with `include_view_scores=True`. See
[multi-view ranking](docs/MULTIVIEW_RANKING.md). Existing detectors and
reference-assisted proposals are unchanged.

## Ranked code descriptors

The v0.32 code path applies a separate locally trained Extra-Trees model to
the actual pre-fusion TriCore descriptors. Existing hybrid keys are annotated,
and accepted keys absent from the complete prior hybrid population are exposed
as `new_candidates`. This extends autonomous code-backed discovery without
silently changing the established hybrid list. See
[ranked code descriptors](docs/CODE_RANKING.md).

## Tolerant reference retrieval

The optional v0.33 `discover_similar_records()` path searches unchanged inline axis prefixes and compares altered typed payloads, with ambiguity and lineage gates. See [tolerant reference retrieval](docs/SIMILAR_RECORDS.md). It does not change blind recognition or certify names.

## Adaptive axis recognition

The optional v0.34 `discover_adaptive_records()` path searches reviewed count fields, then tests axis magnitude, spacing, direction and numeric payload similarity. It can recover relocated records with changed axis points and values; ambiguous matches remain separate. See [adaptive reference retrieval](docs/ADAPTIVE_RECORDS.md).

## Intelligent naming

The optional v0.35 locally trained topology model predicts reviewed function-name hypotheses from decoded axes, table values and storage order, without a matching source image. See [function naming](docs/FUNCTION_NAMING.md). Unknown or ambiguous layouts abstain; existing names and discovery remain unchanged.

## Contextual naming

The optional v0.36 graph-context model adds shared typed axes, local table neighborhoods and code-routine evidence to decoded surface features. See [contextual naming](docs/CONTEXT_NAMING.md). Unique counted inline layouts can be reconstructed explicitly, and reviewed references can be joined to graph rows for local training. The naming path returns separate hypotheses and never changes blind detection.

## Fused function naming

The optional v0.37 decision layer combines surface, graph context and reviewed reference retrieval while preserving blind and reference-assisted hypotheses separately. Conflicts abstain; reference-only records do not change discovery. See [fused function naming](docs/FUNCTION_FUSION.md).

## Local calibration knowledge

The optional v0.38 SQLite store keeps reviewed decoded tables and provenance locally, deduplicates surfaces and builds matched-vocabulary naming models without re-reading original references. See [local knowledge base](docs/KNOWLEDGE_BASE.md). No database, private model or firmware is shipped.

## Adaptive knowledge retrieval

The optional v0.39 local snapshot searches changed and resized surfaces, ranks related stored images and prioritizes human review without promoting its own suggestions to training data. See [knowledge base](docs/KNOWLEDGE_BASE.md).

## Validation and development

```bash
python -m pip install -e ".[learning,code,definitions]"
python -m unittest discover -s tests -v
```

With the pinned Studio dependency installed, run the upstream integration
tests separately:

```bash
python tests/integration_studio_reference.py
```

CI uses synthetic fixtures. Evaluate real firmware locally with correctly
matched references, held-out ECU lineages and consistent candidate budgets.
Report coverage, accepted-key agreement, unknown candidates, truncation,
geometry and semantic accuracy separately. Incomplete reference sets do
not establish that every unmatched candidate is false.

## Roadmap

- [x] Original ECU Studio recognition and independent hybrid discovery
- [x] Local portable rankers and axis-aware candidate evaluation
- [x] Special-record recovery and constant-storage evidence
- [x] Conservative reference transfer for related software revisions
- [ ] Stronger code-based lookup recovery and external-axis assignment
- [ ] Better autonomous naming and physical interpretation
- [ ] Independent full-firmware validation on new ECU families
- [ ] Stable SDK contracts, native C ABI / DLL and host integration tests

## Development history

| Milestone | Reference |
| --- | --- |
| v0.21 – original ECU Studio backend | [#21](https://github.com/PCTestAdmin/ECU-Map-Core/pull/21) |
| v0.22 – combined hybrid recognition | [#23](https://github.com/PCTestAdmin/ECU-Map-Core/pull/23) |
| v0.23 – anchored reference transfer | [#24](https://github.com/PCTestAdmin/ECU-Map-Core/pull/24) |
| v0.24 – constant storage | [#25](https://github.com/PCTestAdmin/ECU-Map-Core/pull/25) |
| v0.25 – axis-aware ranking | [#28](https://github.com/PCTestAdmin/ECU-Map-Core/pull/28) |
| v0.26 – special-record recovery | [#29](https://github.com/PCTestAdmin/ECU-Map-Core/pull/29) |
| v0.27 – reference template bank | [develop](https://github.com/PCTestAdmin/ECU-Map-Core/tree/develop) |
| v0.28 – linked map and axis recognition | [develop](https://github.com/PCTestAdmin/ECU-Map-Core/tree/develop) |
| v0.29 – graded reference intelligence library | [develop](https://github.com/PCTestAdmin/ECU-Map-Core/tree/develop) |
| v0.30 – family and code intelligence | [develop](https://github.com/PCTestAdmin/ECU-Map-Core/tree/develop) |
| v0.31 – multi-view hybrid ranking | [develop](https://github.com/PCTestAdmin/ECU-Map-Core/tree/develop) |
| v0.32 – ranked code descriptors | [develop](https://github.com/PCTestAdmin/ECU-Map-Core/tree/develop) |

The v0.25 [competition-selection](https://github.com/PCTestAdmin/ECU-Map-Core/pull/26)
and [record-context](https://github.com/PCTestAdmin/ECU-Map-Core/pull/27)
branches are alternative research proposals, not included in the v0.32 lineage.
Earlier milestones remain in Git and the complete pull request history.

## Privacy and licensing

Recognition and training run locally. Do not commit proprietary firmware,
A2L/DAMOS files, extracted definitions, private fingerprints, model weights
or benchmark data. No private pretrained models or OEM files are included.

ECU Studio AI is a separately installed GPL-3.0-only runtime dependency
for the original and hybrid recognition paths. The original engine is not
modified by this project. ECU Map Core is licensed under the GNU General Public License, version 3 only
([GPL-3.0-only](LICENSE)). See [NOTICE](NOTICE) for upstream attribution.
Review applicable license obligations and third-party rights before distributing
a combined SDK or integrating it into proprietary applications. See the
[release gate](docs/RELEASE_GATE.md) and [licensing notes](docs/STUDIO_BACKEND.md).

---

[Repository](https://github.com/PCTestAdmin/ECU-Map-Core) ·
[v0.26 milestone PR](https://github.com/PCTestAdmin/ECU-Map-Core/pull/29) ·
[Development history](https://github.com/PCTestAdmin/ECU-Map-Core/pulls?q=is%3Apr)
