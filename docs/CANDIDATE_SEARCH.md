# Mixed reference learning and definition-free candidate enumeration (v0.5)

The learning API now supports payloads from validated inline STD_AXIS and
external COM_AXIS layouts. Inline extraction requires a final FNC_VALUES
field, so payload start can be derived from the corroborated record size.
No new source files, reference values or learned weights are included.

Install optional dependencies: python -m pip install ".[learning]".

Use read_mixed_pair(a2l_text, firmware_lines) from ecu_map_core.windows
to obtain private training rows after software identity validation. The
existing learning.fit_model and evaluate_split APIs consume these rows.
Split by firmware lineage, remove exact duplicates, and assess near
duplicates separately. Shifted negative windows are reference nonmatches,
not verified non-calibration data.

Given a locally trained model, enumerate possible payloads without a
reference definition:

    from ecu_map_core.search import search_windows
    result = search_windows(raw_binary, model, max_attempts=10000)
    for hit in result.hits:
        print(hit.offset, hit.datatype, hit.count, hit.score)

The default lengths and data types are generic choices, not inferred
dimensions. Alternative hypotheses may overlap. The engine returns the
highest-scoring windows among those actually examined, with a truncation
flag and attempt count. next_offset is the first incompletely processed
offset, not an exact resumption cursor. Addresses are offsets into the
input bytes. For sparse images scan segments independently.

This is a reference implementation and not optimized for whole firmware.
It cannot link external axes, infer shapes from the payload length,
verify map meaning, or establish real detection precision. Scores are
uncalibrated. A full-firmware benchmark must use independently selected
regions and search settings, then compare results against held-out
references. Do not publish private model weights or benchmark inputs.
