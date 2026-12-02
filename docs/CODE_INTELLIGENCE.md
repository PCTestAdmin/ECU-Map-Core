# Static Code Intelligence (experimental v0.8)

The SDK can now attach resolved disassembler data references to inline
structural candidates. This is an evidence import, not a native ECU
disassembler or proof of execution. It does not infer the actual function
of a map from a read instruction alone.

## Local Ghidra adapter

1. Import the raw binary into Ghidra using the correct processor language
   and memory mapping; run analysis and inspect its results.
2. Add tools/ghidra to the local Script Manager directories and run
   ExportEcuCodeEvidence.py in Ghidra's Python/Jython environment.
3. Select the same raw image and its mapped base address. The script
   verifies all bytes against program memory and exports a private JSON
   document of resolved instruction-to-data references.
4. Keep the output outside the repository and load it in your host:

    import json
    from ecu_map_core import analyze, CodeEvidence

    evidence = CodeEvidence(raw_binary, json.loads(private_export_text))
    result = analyze(raw_binary, code_evidence=evidence)

The exporter is an initial adapter for one contiguous byte-addressed
mapping, not tested inside Ghidra yet. The importer supports explicit
non-overlapping multiple segments. It requires a matching SHA-256 digest,
checks source and target mappings and distinguishes header, axis, payload
and interior targets. A different image is rejected. The digest binds
the export to bytes, not to the correctness of the disassembly or an
authentic source. Trust only locally generated, reviewed evidence.

The SDK returns candidate-level code evidence and code_groups for
candidates co-referenced by static functions. It keeps structure,
model score, semantic topic, reference name and code evidence separate.
Absence of an imported reference does not mean a map is unused.
An exported reference may be a pointer, false disassembly or a manual
annotation. Indirect address reconstruction, call/dataflow analysis,
lookup-function identification and function naming remain future work.
There is no guaranteed architecture coverage. Ghidra API reference:
https://ghidra.re/ghidra_docs/api/ghidra/program/flatapi/FlatProgramAPI.html

## Evaluation

The benchmark module provides exact matching on payload file offset,
shape, datatype and byte order:

    from ecu_map_core.benchmark import MapKey, evaluate_analysis
    metrics = evaluate_analysis(result, private_truth_keys, image_bytes=len(raw_binary))

The caller must prepare ground truth independently, map addresses to file
offsets and establish reference completeness and independent ECU lineages.
Truncated or range-limited scans are labeled partial. Duplicate exact
hypotheses are counted once; alternative datatypes count as distinct
hypotheses. No full-image error density is reported on partial scans.
These metrics do not establish semantic correctness or ground truth
completeness. Use independent software families and measure coverage,
runtime and reviewed functional accuracy separately.

No private images, analysis projects, exported addresses, names, hashes,
reference indices, model weights or actual evaluation data are committed.
