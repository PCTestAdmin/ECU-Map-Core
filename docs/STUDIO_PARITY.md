# ECU Studio AI capability parity

Reference: ECU Studio AI main at 0df29ee6360f2efdfd195a058966ae7586e4c29c.
See https://github.com/PCTestAdmin/ECU-Studio-AI/tree/0df29ee6360f2efdfd195a058966ae7586e4c29c.

Parity means equivalent useful SDK behavior AND comparison on the same
lawfully usable data, not merely a module with a similar name.
The source project distinguishes historical measurements, development
measurements, experimental methods and independent validation. Its published
metrics cannot be inherited by this SDK.

| Source functionality | Source module | Core status |
| --- | --- | --- |
| Profile/region detection | profiles, data_regions, region_classes | Partial: architecture signatures and region hints; ECU profiles and pointer tables missing |
| Header and curve records | axis_records, curve_records | Partial: optional 30 packed profiles, mixed widths; no record-chain recovery |
| Headerless inferred row pitch | structure_scan | New bounded variable-grid surface search; not equivalent pitch inference |
| Native CPU reference detection | cpu_refs, structure_scan, tricore_refs | Partial TriCore address pairs and explicit C16x/ST10, 8051, HC11 pattern scans |
| TriCore call/lookup roles and dataflow | tricore_refs, tricore_flow | Partial: explicit blocks, straight-line trace and reviewed contracts; no automatic role discovery |
| Shared axis object identity | axis_refs | Partial co-reference hypotheses |
| Typed geometry reconciliation | fusion, precision | Partial exact-key fusion |
| Sister-version name transfer | name_transfer | New stricter unique-context transfer subset |
| Definition-based labels/functions | intelligence, function_id | Partial weak topics and exact content; function graph missing |
| A2L/XDF/RomRaider/CSV import | a2l, xdf, romraider, definitions | Independent bounded subsets of all four formats; incomplete |
| Reviewed learning gates | recognition/safe_classifier | Missing robust promotion gate |
| UI, firmware editing, flash workflows | UI and editing modules | Intentionally outside SDK scope |

## New independent APIs

    from ecu_map_core import SurfaceConfig, search_surfaces, transfer_names
    surface = search_surfaces(raw_binary, SurfaceConfig())
    proposals = transfer_names(source, target, reviewed_definitions,
                               same_lineage=True, target_analysis=target_scan)

Surface search enumerates configured row and column sizes independently,
using both directional variations. It works without code anchors but
does not infer unrestricted row pitch, exact boundaries, axes or semantics.
It has explicit stride, cell budget and top-k omissions. Flat maps and
repeated rows/columns are excluded from this heuristic; other detectors
are needed for those maps. No real-firmware improvement is claimed.

Transfer requires a digest-bound source document with file offsets, packed
ROW_DIR data, typed shape, name and reviewed=true per map, and an explicit
caller lineage attestation. Both immediate flanking contexts must be
informative and unique in both images and agree on displacement. Changed
values require a target typed-key detection and numeric similarity.
No axes, units, scaling or verified function status is transferred.
It is intentionally stricter than ECU Studio's anchor-chain transfer
and may miss many valid transfers. Conflicting names abstain.

## Comparative evaluation

The optional developer-only tools/compare_studio.py imports the actual
scanner from a separately installed ECU Studio checkout. It is not a
runtime dependency or a bundled copy. Use a local authorized environment,
and independently prepared truth JSON: firmware_sha256, address_kind
(file_offset_bytes), candidates with data_offset, shape, datatype and
byte_order. Run:

    python tools/compare_studio.py private/image.bin private/truth.json --lineage local_family_A

Only add --complete-reference for an exhaustive reference. Otherwise
unmatched hypotheses are not treated as false positives. The script
disables bundled definitions in Studio and reports strict typed-key
agreement, recall, omissions and scan time. Different budgets are
reported; results are not a controlled speed benchmark. The script
has not been executed against real firmware yet. v0.13 adds a separate pinned
synthetic integration workflow, unified independent pipeline and parity gate.
See [PARITY_GATE.md](PARITY_GATE.md) for the current command and criteria.
Keep all inputs and outputs outside Git.

The SDK remains independent. No ECU Studio implementation, models or
datasets are copied. ECU Studio is GPL-3.0; commercial distribution
or combining the programs requires a separate license review.

## v0.13 update

A separate explicit reference tool exposes upstream recognition and metadata APIs
for local comparison. It is not part of independent Core and cannot satisfy the
independent parity gate. The current native pipeline still lacks unrestricted
pitch inference, automatic region recognition, verified code-derived lookup roles,
and broader independent definition processing. No measured independent parity.

## v0.15 update

Independent CSV, XML XDF and direct RomRaider definition readers now exist.
Nonpacked storage, legacy XDF, linked XDF axes, RomRaider inheritance and
non-affine conversions remain outside these subsets. The v0.14 pinned Studio
integration passed; independent real-data parity remains unmeasured.

## v0.16 update

The new independent local flow and lookup stages can reconstruct typed
geometry from caller-reviewed block mappings and routine contracts.
Automatic role recovery and branch-aware flow are still missing. v0.15
SDK and pinned Studio integration tests passed. Real-image parity is open.

## v0.17 update

A separate vectorized inline key scanner supports configurable mixed-width
and padded records. It is a candidate generator, not a precision filter or
complete detector. The documented local reference protocol evaluates typed
payload keys without supplying reference addresses to the scan. Private
benchmark inputs and results are not published. Independent full parity
remains unestablished.

## v0.18 update

An optional independent candidate ranker learns from structural search
hypotheses using local reference-match labels. It does not establish
complete map coverage, functional naming or independent production parity.
No trained models or private benchmark results are bundled.

## v0.19 update

Expanded candidate search allows constant payloads, repeated axis points
and descending axes, with an optional expanded-population local ranker.
Full flat axes, external-axis discovery and independent functional parity
are still outstanding. No private measurements or models are included.

## v0.20 update

An optional broad profile catalog, schema-2 candidate-population ranking,
and exact-context transfer across mapped segments extend recognition.
The reference-assisted mode requires reviewed source definitions and an
explicit same-lineage attestation. It is not evidence of independent
functional parity. No private measurements or models are included.

## v0.21 direction change

The primary public recognize() API calls the actual pinned ECU Studio
scanner instead of attempting to reproduce its behavior. Independent
research and parity measurements remain separate. This is actual upstream
reuse, not proof of independent parity. See [STUDIO_BACKEND.md](STUDIO_BACKEND.md)
for installation, GPL licensing and the exact-result integration test.

## v0.22 update

The optional hybrid API merges exact typed keys from actual Studio output
and independent inline discovery. A local schema-3 ranker may select
from this union while retaining rejected and unsupported observations.
This is a combined backend, not an independent Studio replacement.
See [hybrid recognition](HYBRID_RECOGNITION.md). No private model or
measurement is published.
