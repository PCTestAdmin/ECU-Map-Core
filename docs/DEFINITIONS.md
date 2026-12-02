# Independent definition interoperability (v0.15)

The new module reads supported local definition records without a Studio
installation, firmware editing or arbitrary expression execution. Install
the optional XML parser with:

    python -m pip install ".[definitions]"

    from ecu_map_core import import_csv, import_xdf, import_romraider, decode_definition

    document = import_xdf(raw_binary, definition_text)
    matrix = decode_definition(raw_binary, document, document["candidates"][0])

All three functions return a digest-bound document, with file offsets,
typed geometry, packed storage order, affine scaling, source names,
rejection counts and resource truncation. Digest binding means the result
belongs to the supplied bytes, not that the source definition is correct.
Names and function hints remain unverified. CSV and XDF do not prove ECU
identity. RomRaider requires one matching internal ROM ID and exact size.

Supported subsets:

- ECU Studio-style CSV with name, offset, rows, cols, dtype, endian,
  factor, bias and unit. No nonpacked storage or external-axis columns.
- XML XDF tables/constants with direct packed 8/16/32-bit integer
  storage, row/column-major order, base offsets and affine math. Direct
  stored axis descriptors may be preserved. Complete finite zero-based
  numeric LABEL values are preserved as fixed physical breakpoints with no
  stored address; incomplete or conflicting labels stay unknown with an
  axis diagnostic, never falling back to embedded storage. Explicit Z
  row/column and X/Y count declarations must agree, including embedded
  vector dimensions; explicit Z indexcount must match the cell count.
  Missing or linked axes stay unknown. Legacy text XDF, linked axes, arbitrary strides, non-affine
  formulas and other flags are not supported.
- RomRaider direct numeric 2D/3D tables, numeric static or direct stored
  axes, affine scaling and explicit endian. Inheritance, includes,
  categorical axes and switches are not supported.

The affine parser accepts only a bounded AST of numeric literals, X/x,
addition, subtraction, multiplication by constants and division by
nonzero constants. XML parsing forbids DTD, entities and external
resources. No eval, scripts, external files or network requests.

decode_definition reconstructs rows and columns from the selected record
and returns raw and physical matrices, without marking a function
verified. Axis descriptors can be decoded separately if stored; static
axes already contain their declared values. Imported records cannot be
treated as reviewed source labels without independent review.

The implementations are independently written, not copied from
ECU Studio AI. These subsets improve interoperability but do not establish
complete import parity or autonomous recognition accuracy. Tests use
artificial fixtures only. Keep private definitions and outputs outside Git.
