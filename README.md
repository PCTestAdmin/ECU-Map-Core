# ECU Map Core

**An embeddable intelligence engine for automotive ECU calibration analysis.**

Experimental SDK v0.26.0 · Python 3.10+ · Local and offline · Read-only

ECU Map Core is a headless library intended for calibration editors, engineering
workbenches and other host applications. It is not a standalone editor, chatbot,
cloud API or general-purpose LLM. It combines deterministic binary analysis,
locally trainable machine learning and reference-backed interpretation.

> Research prototype. Do not use its hypotheses as verified calibration
> definitions. No confirmed WinOLS integration, commercial release or
> production-grade detection accuracy is claimed.

## Special-record recovery (v0.26)

    from ecu_map_core import special_record_evidence
    extra = special_record_evidence(segments, hybrid_result)

Optional separate coverage evidence for bounded flat axes, float32
curves and bracketed records. New keys are not automatically accepted
or scored by earlier models. See [special-record recovery](docs/SPECIAL_RECORD_RECOVERY.md).

## Axis-aware hybrid ranking (v0.25)

    from ecu_map_core import recognize_hybrid
    result = recognize_hybrid(segments, private_axis_model, threshold=.95)

Schema-5 models add 12 axis/header/boundary features to the 48 existing
hybrid features and train using weighted hard-nonmatch strata. Optional
same-start or nonoverlapping views preserve competing hypotheses. See
[axis-aware ranking](docs/AXIS_AWARE_RANKING.md). The raw candidate
population and original ECU Studio engine remain unchanged.

## Constant storage evidence (v0.24)

    from ecu_map_core import recognize_constant_blocks, constant_block_evidence
    blocks = recognize_constant_blocks(firmware, private_constant_block_model)
    evidence = constant_block_evidence(segments, hybrid_result, private_constant_block_model)

The optional blind storage scanner finds bounded repeated-cell runs and
scores interval hypotheses with a local schema-4 model. It retains
alternative geometries, types and endian interpretations. It neither
recovers actual external axes nor changes existing hybrid selections.
See [constant storage evidence](docs/CONSTANT_STORAGE.md).

## Anchored reference-assisted recognition (v0.23)

    from ecu_map_core import transfer_anchored_records, compare_anchor_hypotheses
    transfer = transfer_anchored_records(source_segments, target_segments,
                                         reviewed_definitions, same_lineage=True)
    assisted = compare_anchor_hypotheses(blind_hybrid_result, transfer)

The local optional reference transfer uses globally unique bracketing
anchors and identical payload bytes in related images. It is deliberately
separate from autonomous recognition and does not validate target axes,
storage traversal or scaling. See [anchored reference transfer](docs/ANCHOR_TRANSFER.md).

## Hybrid recognition (v0.22)

    from ecu_map_core import recognize_hybrid
    result = recognize_hybrid([(0, firmware)], private_hybrid_model, threshold=.5)

The optional hybrid path runs the real ECU Studio engine and the
independent broad inline scanner. Exact typed mapped payload keys are
merged, native observations retained, and an optional local schema-3
ranker selects candidates using 48 numeric features including source
membership. Without a model this is a raw union, not a curated map list.
Original rejected and unscored candidates remain available. See
[hybrid recognition and local training](docs/HYBRID_RECOGNITION.md).
The original recognize() API is unchanged.

## Primary recognition backend (v0.21)

ECU Map Core now directly uses the actual ECU Studio AI recognition engine
for its primary headless recognition API. No upstream repository is changed.
Install the pinned engine in a separate local environment as described in
[installation and licensing](docs/STUDIO_BACKEND.md).

    from pathlib import Path
    from ecu_map_core import recognize

    result = recognize(Path("original.bin").read_bytes())

    # From C#, C++ or another host via local JSON:
    # ecu-map-recognize original.bin

The API preserves the complete upstream candidate list and native metadata,
including axis information and code evidence. The existing independent
experiments remain available, but do not replace or filter these results.
For a reference-free benchmark use recognize(data, use_definitions=False).
The upstream engine is GPL-3.0-only; review distribution obligations before
embedding or shipping a combined product. No GUI, cloud or firmware writes.

## Architecture

    Host application (Python; other languages via a future native ABI)
        |
        +-- analyze() / versioned JSON
                |
                +-- Binary layout discovery
                +-- Optional learned payload score
                +-- Optional semantic topic prediction
                +-- Optional exact reference-name matching
                +-- Optional static code references and function groups

    Local reference data pipeline (A2L + matched firmware)
        +-- Identity and layout validation
        +-- Raw training data extraction
        +-- Reference-supported physical conversion
        +-- Optional local model training

The core and its optional machine-learning components never require remote
AI services. Models and reference indices are supplied by the host.

## Quick start

For the legacy independent API (not the primary recognition path):

    python -m pip install .

    from pathlib import Path
    from ecu_map_core import analyze, PROFILES

    firmware = Path("original.bin").read_bytes()
    result = analyze(firmware, profiles=[PROFILES["u16_counts_inline_xy_u16"]],
                     max_attempts=100000)

    for candidate in result["candidates"]:
        print(candidate["data_offset"], candidate["shape"], candidate["semantic"])

Install the optional learning dependencies with:

    python -m pip install ".[learning]"

Pass locally trained detection_model and semantic_model, or a private
reference_index, as keyword arguments to analyze(). Without these inputs
the corresponding evidence is marked not_requested. Nothing is downloaded.

The existing subprocess adapter remains available for non-Python hosts:

    python -m ecu_map_core original.bin --layout u16_counts_inline_xy_u16

This emits legacy v2 layout JSON, not the integrated v3 analysis. The native
C ABI/DLL is planned. There is no vendor-specific adapter yet.

## Capabilities and evidence

| Capability | Current state |
| --- | --- |
| Generic inline curves and tables | Supported layout hypotheses |
| 8/16/32-bit signed and unsigned, float32 | Profile-dependent |
| Intel HEX / Motorola S-record | Local parsing, integrity checks |
| Matched A2L reference extraction | Bounded subset, EPK required |
| External/shared axes | Reference extraction and experimental co-reference hypotheses |
| Neural candidate ranking | Local optional MLP, uncalibrated |
| Headerless window enumeration | Standalone bounded search |
| Unanchored surface discovery | Experimental variable-grid search (NumPy) |
| Sister-version name transfer | Conservative unique-context subset; not verified |
| Code-anchored variable rectangle search | Experimental, configurable shape range |
| Reference-based name suggestion | Exact typed-content match; ambiguity retained |
| Semantic topics | Experimental numeric classifier, abstention |
| Physical unit and scaling | Matched A2L conversion subset only |
| Architecture and region inspection | Independent signature hypotheses for TriCore, C16x, ARM Cortex-M and AVR; data/text/padding hints |
| Mixed-width records | Optional catalog of 30 packed layouts, including byte curves and selected asymmetric axes |
| CSV / XDF / RomRaider | Independent packed definition subsets, affine decoding |
| Vectorized inline key discovery | Separate NumPy API, 31 configurable generic profiles, explicit limits |
| Integrated SDK | v3 inline API and unified independent multi-detector pipeline |
| C16x/ST10, HC11, 8051 | Explicit-region immediate address hypotheses |
| ECU Studio recognition | Primary recognize() SDK backend calling the actual pinned engine; separate local installation required |
| Independent parity gate | Strict typed 2D geometry evaluation; real-data validation pending |
| Static code cross-references | Import and candidate association; Ghidra adapter untested |
| In-process TriCore disassembly | Optional Capstone; adjacent address-pair hypotheses |
| Candidate fusion | Exact typed keys, same-start conflicts retained |
| External axis hypotheses | Counted records at same-function static targets; not verified |
| Lookup argument recovery / dataflow | Bounded straight-line TriCore with caller-reviewed contracts; indirect flow missing |
| Exact typed candidate benchmark | Implemented; independent real-firmware evaluation pending |
| Native DLL / WinOLS integration | Planned, not verified |

No model is bundled. Training is local and depends on lawfully usable,
reviewed data. Identical raw values may represent different functions.
A structural score, a learned score, a topic and a reference name are
different evidence types; none alone proves a function. Unknown values
remain null rather than guessed. The SDK retains multiple hypotheses.

## Static Code Intelligence

    import json
    from ecu_map_core import CodeEvidence, analyze
    evidence = CodeEvidence(firmware, json.loads(private_export_text))
    result = analyze(firmware, code_evidence=evidence)

The local Ghidra export adapter is an initial implementation, not yet tested
inside Ghidra. The importer binds static references to an exact firmware hash,
checks address mappings and reports header, axis, payload and interior hits.
Shared function references are reported separately; they do not prove map
meaning. See [Code Intelligence and benchmarking](docs/CODE_INTELLIGENCE.md).

## Code-anchored geometry (v0.9)

    from ecu_map_core import GeometryConfig, search_anchored_geometry
    geometry = search_anchored_geometry(firmware, evidence, GeometryConfig())

The separate search enumerates possible rectangular payload shapes at imported
static reference targets. It reports competing shape/type hypotheses and
explicit resource limits, not confirmed map dimensions or names.
See [geometry and ECU Studio AI architectural comparison](docs/GEOMETRY.md).

## TriCore code analysis and evidence fusion (v0.10)

    python -m pip install ".[code]"

    from ecu_map_core import scan_tricore, analyze, search_anchored_geometry, fuse_candidates

    evidence, diagnostics = scan_tricore(
        firmware, segments=private_segments, code_ranges=private_code_ranges, version="162")
    inline = analyze(firmware, code_evidence=evidence)
    anchored = search_anchored_geometry(firmware, evidence)
    combined = fuse_candidates(inline, anchored)

The optional Capstone adapter disassembles explicitly mapped executable regions
and recognizes adjacent MOVH.A/LEA address-formation pairs. It does not prove
memory accesses, function roles or control flow. Fusion retains exact-key
observations and competing same-start hypotheses, without inventing certainty.
See [TriCore analysis and fusion](docs/TRICORE.md).

## External axis intelligence (v0.11)

    from ecu_map_core import AxisProfile, link_axes

    axes = link_axes(firmware, evidence, combined,
                     profiles=[AxisProfile("uint16","uint16","little")])

The scanner tests counted external axis records at targets referenced by
the same imported static function as a payload. Storage identities are
grouped by address, competing interpretations and unresolved X/Y orientation
are retained. The in-process TriCore adapter does not yet recover function
identities; a suitable static reference export is necessary for this step.
See [external axis intelligence](docs/AXIS_INTELLIGENCE.md).

## ECU Studio AI parity (v0.12)

The [capability parity matrix](docs/STUDIO_PARITY.md) tracks which
analysis functions from ECU Studio AI have independent SDK equivalents.
A similar feature is not proof of equivalent accuracy. Editing, GUI and
flash workflows are deliberately outside scope.

    from ecu_map_core import SurfaceConfig, search_surfaces, transfer_names

    surface = search_surfaces(firmware, SurfaceConfig())
    names = transfer_names(source_bytes, firmware, reviewed_source_definitions,
                           same_lineage=True, target_analysis=surface)

Both APIs return unverified hypotheses; name transfer does not transfer
axes, scaling or units. Surface search needs the optional learning extra.
The local comparison tool tools/compare_studio.py is developer-only and
requires a separately installed ECU Studio checkout. This older independent path has no Studio runtime dependency; the new
recognize() API requires a separately installed Studio engine.

## Unified pipeline and parity baseline (v0.13)

    from ecu_map_core import analyze_full
    result = analyze_full(firmware)

The independent pipeline combines inline and unanchored searches plus optional
code-anchored search and external-axis hypotheses. It preserves separate
observations and reports per-stage search limits. Install the optional learning
extra for the surface scanner; use include_surface=False for inline-only use.

The separate local reference adapter tools/studio_reference.py calls a reviewed
ECU Studio AI 1.21.0-rc2 installation for baseline comparison. The older independent pipeline does
not depend on it. Its output is explicitly marked external and cannot count
as independent parity. The new comparison gate requires independently attested
lineages, complete references and no loss in per-case typed geometry metrics.
See [parity baseline and gate](docs/PARITY_GATE.md).

## Image context and mixed-width records (v0.14)

    from ecu_map_core import analyze_full, extended_record_profiles
    result = analyze_full(firmware, profiles=extended_record_profiles(),
                          max_inline_attempts=10_000_000)

The independent pipeline reports CPU signature hypotheses and region
coverage by default. It abstains on conflicting or insufficient evidence.
Optional suppress_pattern_only=True moves near-total text/padding
surface-only hypotheses into an audit array, never discarding structural
or code-anchored observations. No automatic calibration window or base
address is claimed. The optional catalog extends the original seven
packed record profiles to 30; larger profile sets consume more attempts.
See [image context](docs/IMAGE_CONTEXT.md).

## Definition interoperability (v0.15)

    python -m pip install ".[definitions]"

    from ecu_map_core import import_xdf, decode_definition
    definitions = import_xdf(firmware, xdf_text)
    matrix = decode_definition(firmware, definitions, definitions["candidates"][0])

The SDK independently reads packed CSV, XML XDF and direct RomRaider
definitions. ROM identity checks, safe affine math, explicit storage order
and bounds checks are supported within documented subsets. Names and
scaling are source metadata, not independently verified function labels.
See [definition interoperability](docs/DEFINITIONS.md).

## Bounded TriCore flow and lookup recovery (v0.16)

    from ecu_map_core import scan_tricore_flow, recover_lookup_maps, analyze_full
    evidence, flow = scan_tricore_flow(
        firmware, segments=private_segments, blocks=reviewed_basic_blocks)
    lookup = recover_lookup_maps(firmware, evidence, flow, reviewed_contracts)
    result = analyze_full(firmware, code_evidence=evidence, flow=flow,
                          lookup_contracts=reviewed_contracts)

The optional Capstone-based trace tracks local address constants, register
copies, symbolic memory loads, direct calls and possible result stores.
Unknown instructions and unresolved control flow stop the trace. With
explicit reviewed callee contracts, counted axes and mapped packed
payloads can produce typed lookup geometry hypotheses. Automatic routine
identification, branch joins, global bases and real-ECU validation remain
open. See [lookup flow](docs/LOOKUP_FLOW.md).

## Vectorized inline discovery (v0.17)

    from ecu_map_core.fast_scan import scan_inline_keys, EXTENDED_PROFILES
    keys, diagnostics = scan_inline_keys(firmware, profiles=EXTENDED_PROFILES)

The optional learning extra provides NumPy. The separate key scanner
enumerates mixed-width and padded inline records efficiently across raw
segments without reference definitions. Keys are unverified payload
hypotheses, not named or scaled maps. Wider enumeration can increase
both reference coverage and false hypotheses; the scanner does not
resolve external axes or storage order. See
[vectorized discovery and local validation protocol](docs/VECTORIZED_DISCOVERY.md).

## Learned candidate ranking (v0.18)

    from ecu_map_core.ranking import discover_ranked
    result = discover_ranked(firmware, local_model, threshold=.5)

The separate ranking API uses a locally trained numeric tree model on
actual generated candidate features. Selected and rejected candidates
remain visible. Scores are uncalibrated; names, axes, units and function
identity are not verified. See [candidate ranking](docs/CANDIDATE_RANKING.md).

## Expanded coverage (v0.19)

    from ecu_map_core.ranking import discover_ranked
    result = discover_ranked(firmware, expanded_local_model,
                             expanded=True, threshold=.5)

Expanded discovery supports constant payloads and non-strict monotone
axes (including descending axes). Completely flat axes remain excluded.
An optional larger locally trained tree ensemble supports the expanded
candidate population. Prior defaults are unchanged; scores are
uncalibrated and higher coverage is not proof of correct selection.
See [expanded coverage](docs/EXPANDED_COVERAGE.md).

## Contextual candidate selection (v0.20)

The broad packed-record catalog contains 66 layout profiles. Schema-2
rankers use 46 numeric features, including candidate-population context.
They require a complete segment scan with matching discovery settings.
Schema-1 models remain available.

    from ecu_map_core.ranking import discover_ranked
    result = discover_ranked(firmware, local_context_model, threshold=.5)

A separate optional exact-context transfer API can reuse reviewed
definitions across explicitly related mapped images. This mode is not
autonomous recognition. See [contextual ranking and reference
transfer](docs/CONTEXT_RANKING.md) for limits and usage.

## Physical interpretation

    from ecu_map_core.physical import ingest_physical

    examples, skipped = ingest_physical(a2l_text, firmware_lines)

For supported matched A2L records, raw values remain intact and physical
values, factors, offsets, units and reference signal identifiers are
returned separately. IDENTICAL, LINEAR and invertible affine RAT_FUNC
conversions are supported. Unsupported formulas, tables, unit overrides
and inconsistent external axis conversion metadata are not guessed.
A raw scan never transfers scaling from a content match alone.

## SDK reference

| API | Purpose |
| --- | --- |
| scan() | Legacy v1 generic layout + optional centroid classification |
| scan_layouts() | v2 structural profile enumeration |
| analyze() | v3 combined inline candidate evidence |
| search_windows() | Bounded raw payload ranking without A2L |
| import_csv() / import_xdf() / import_romraider() | Local definition subsets |
| decode_definition() | Packed raw and affine physical matrix decoding |
| detect_architecture() / inspect_regions() | CPU signature and data-region hypotheses |
| extended_record_profiles() | Optional 30 packed record profiles |
| analyze_full() | Consolidated independent multi-detector analysis |
| scan_legacy_refs() | Selected C16x/ST10, HC11 and 8051 address patterns |
| parity_gate() | Strict per-case typed geometry parity assessment |
| scan_tricore_flow() | Bounded local register/call/memory origins |
| recover_lookup_maps() | Geometry using caller-reviewed lookup contracts |
| scan_tricore() | In-process TriCore address-pair hypotheses |
| search_surfaces() | Bounded unanchored surface hypotheses |
| transfer_names() | Reviewed sister-version name suggestions |
| link_axes() | Bounded external axis and shared storage hypotheses |
| fuse_candidates() | Exact typed candidate consolidation |
| CodeEvidence | Firmware-bound static reference importer |
| search_anchored_geometry() | Bounded variable-rectangle hypotheses at code anchors |
| evaluate_analysis() | Exact typed candidate evaluation |
| ingest_references() | Matched reference raw extraction |
| ingest_physical() | Matched reference physical metadata |
| read_mixed_pair() | Local candidate training examples |
| fit_model() | Local neural candidate model |
| fit_topics() | Local topic classification baseline |
| index_reference_pair() | Local exact-content reference index |

All raw-binary scan addresses are file offsets, not ECU addresses.
Search budgets and truncation must be respected. Headerless candidates
may receive separate axis hypotheses but do not have verified dimensions or axis assignments.

## Documentation

- [Hybrid recognition and local training](docs/HYBRID_RECOGNITION.md)
- [Primary ECU Studio recognition backend](docs/STUDIO_BACKEND.md)
- [Contextual ranking and exact-context transfer](docs/CONTEXT_RANKING.md)
- [Expanded structural coverage and training](docs/EXPANDED_COVERAGE.md)
- [Local candidate ranking](docs/CANDIDATE_RANKING.md)
- [Vectorized discovery and local validation](docs/VECTORIZED_DISCOVERY.md)
- [Bounded TriCore dataflow and lookup contracts](docs/LOOKUP_FLOW.md)
- [CSV, XDF and RomRaider definition interoperability](docs/DEFINITIONS.md)
- [Image context and mixed-width records](docs/IMAGE_CONTEXT.md)
- [Reference baseline and parity gate](docs/PARITY_GATE.md)
- [ECU Studio AI capability parity and local comparison](docs/STUDIO_PARITY.md)
- [External axis intelligence](docs/AXIS_INTELLIGENCE.md)
- [TriCore analysis and fusion](docs/TRICORE.md)
- [Code-anchored geometry and architectural comparison](docs/GEOMETRY.md)
- [Static code evidence and exact benchmark](docs/CODE_INTELLIGENCE.md)
- [Integrated SDK and physical interpretation](docs/SDK.md)
- [Reference ingestion and data privacy](docs/REFERENCE_INGESTION.md)
- [Local neural learning](docs/LEARNING.md)
- [Candidate search and mixed training](docs/CANDIDATE_SEARCH.md)
- [Semantic classification and reference matching](docs/SEMANTIC.md)

## Validation and development

    python -m pip install -e ".[learning,code,definitions]"
    python -m unittest discover -s tests -v

CI uses synthetic fixtures on Windows and Linux. A passing software test
suite is not a real-ECU detection benchmark. Separate evaluation by firmware
lineage, exclude exact and near duplicates, distinguish candidate-window
classification from full-image detection, validate semantic labels manually,
and report rejected cases, false positives, precision and recall.

## Roadmap

- [x] Generic layout engine and local reference extraction
- [x] Local trainable candidate and topic classifiers
- [x] Bounded definition-free window enumeration
- [x] Integrated inline analysis API and reference conversion subset
- [x] Code-anchored variable shape hypotheses (standalone prototype)
- [x] External counted-axis hypotheses and storage grouping
- [ ] Verify headerless boundaries and axis assignments with lookup argument evidence
- [x] Initial in-process TriCore address-pair analysis and same-start hypothesis fusion
- [x] Initial straight-line TriCore flow and reviewed-contract lookup recovery
- [ ] Automatic routine roles, branch-aware flow, C16x/ST10 and cross-offset conflict resolution
- [x] Conservative relocation-aware name transfer subset and unanchored surface search
- [x] Unified independent pipeline, legacy address patterns and explicit reference mode
- [x] Initial architecture and region evidence, extended packed record catalog
- [x] Independent CSV, XML XDF and direct RomRaider reader subsets
- [ ] Broader definition support, measured independent parity, broader transfer and reviewed model promotion gates
- [x] Static cross-reference import and candidate association
- [x] Exact typed candidate benchmark mechanics
- [ ] Validate Ghidra exporter on real architectures; indirect addressing, dataflow and lookup routines
- [ ] Reviewed functional labels and physical knowledge constraints
- [ ] Full-firmware benchmarks on independent ECU families
- [ ] Native C ABI, DLL, packaging and host integration tests

## Privacy and licensing

Never commit proprietary firmware, A2L/DAMOS files, extracted reference
data, private fingerprints, disassembly projects, code-reference exports, trained weights or evaluation inputs.
Keep these artifacts outside the repository. Ignore rules help prevent
accidental commits but are not a security boundary. Tests use synthetic
data only.

This repository does not yet specify a distribution license. Initial code
was also published on a branch of ECU Studio AI (GPL-3.0); review applicable
rights and obligations before commercial distribution. No OEM files or
private pretrained weights are included.
