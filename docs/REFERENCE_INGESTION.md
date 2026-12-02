# Local reference ingestion (experimental)

This module is a training-data preparation step, not autonomous discovery
and not a trained semantic classifier.

    from pathlib import Path
    from ecu_map_core.reference import ingest_references

    with Path("local/firmware.hex").open(encoding="ascii") as hex_file:
        examples, skipped = ingest_references(
            Path("local/definition.a2l").read_text(encoding="latin-1"),
            hex_file,
        )

No output files or network requests are made by the API. The returned
objects may contain confidential names, addresses and raw values; keep
them in private storage. Never commit real firmware, A2L definitions,
exports, derived data or trained weights. Synthetic test fixtures only.

Supported subset:
- Intel HEX record checksums, extended linear/segment addresses, sparse
  ranges, overlap and missing EOF rejection.
- Single A2L module, explicit global byte order, EPK/ADDR_EPK match.
- CURVE and MAP characteristics, record layout and external axis lookup.
- Direct separately stored COM_AXIS vectors with known lengths, or
  STD_AXIS records with inline count/axis/value fields and explicit
  reserved fields. Matching DP_BLOB address and size required.
- Raw signed/unsigned integer and float32 values; storage order retained,
  no automatic conversion or semantic classification.

Limitations: not a complete ASAM parser. Implicit alignment and padding,
variable-length records, indirect layouts, FIX_AXIS, mixed axis modes,
address extensions, conversion functions and multiple modules require
additional support. EPK matching is an identity check, not cryptographic
proof. DP_BLOB corroborates the declared size, not the correctness of
every decoded physical value. Review extracted examples before training.

For training and evaluation split by firmware lineage and software family
rather than random individual maps, deduplicate repeated data, and include
hard negatives. Measure exact location/shape recall and precision separately
from semantic classification. Do not train on unverified functional labels.

### Motorola S-record (v0.4.1)
The same ingestion API accepts S1/S2/S3 data records and validates checksums,
record counts, termination and address overlaps. No automatic relocation or
EPK bypass is performed. Keep original and derived data outside Git.

### Import diagnostics
Malformed A2L fixed-parameter blocks and missing option values raise ValueError
with block context. Malformed XDF and RomRaider XML raises ValueError with
parser position; defusedxml security exceptions remain unchanged.
Quotes inside A2L strings may be written `\"` or `""`; both stay inside the
one string token, so a long identifier with doubled quotes no longer shifts the
fixed parameters of its block.
`DP_BLOB` accepts the form `extension address size` (compared with the
CHARACTERISTIC address for size evidence) and the ETK form `address size`
(valid, no size evidence). Fewer than two values is a truncated block.
The expanded inventory API supports explicitly declared reserved fields before
external axis vectors (with or without a raw count). No implicit padding is
inferred; all consumed bytes must be mapped. Payload size/count evidence and
EPK requirements are unchanged. The older strict example extractor retains
its original subset.
