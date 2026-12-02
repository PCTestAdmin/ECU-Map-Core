# In-process TriCore evidence and candidate fusion (experimental v0.10)

Install the optional disassembler locally:

    python -m pip install ".[code]"

The adapter uses Capstone 5.x TriCore modes; select the correct processor
version and map the raw image explicitly. Supply known executable ranges
in file offsets. No automatic CPU or executable region identification.

    from ecu_map_core import scan_tricore, analyze, search_anchored_geometry, fuse_candidates

    evidence, diagnostics = scan_tricore(
        raw_binary, segments=private_segments, code_ranges=private_code_ranges,
        version="162")
    inline = analyze(raw_binary, code_evidence=evidence)
    anchored = search_anchored_geometry(raw_binary, evidence)
    candidates = fuse_candidates(inline, anchored)

The initial native adapter recognizes adjacent MOVH.A / LEA pairs with
matching source registers. LEA offsets are signed 16-bit; addresses wrap
to 32 bits. It emits mapped address-formation hypotheses, not proven
memory reads, calls or function roles. It stops at undecodable gaps, does
not follow branches or infer global bases, and has explicit byte and
instruction budgets. The caller remains responsible for correct mappings
and code ranges. Static references can point to non-calibration objects.
Cached/uncached aliases are not resolved automatically.

Fusion merges exact typed payload keys and preserves alternative shapes
and types at the same start. Original observations are retained, not
combined into a probability. Both scans may reuse the same code evidence;
agreement is not necessarily independent. Cross-offset overlaps and
semantic contradictions are not yet resolved. The fusion helper requires matching firmware SHA-256 digests emitted by both scans. Digests remain local and do not establish provenance of an untrusted result.

References for the independent adapter implementation:
- Infineon TriCore TC1.6.2 architecture manual, volume 2, address arithmetic:
  https://www.infineon.com/assets/row/public/documents/10/44/infineon-aurix-architecture-vol2-usermanual-en.pdf
- Capstone disassembly library: https://github.com/capstone-engine/capstone
- ECU Studio AI architecture review: see GEOMETRY.md.

Synthetic tests exercise signed offsets, invalid pair rejection, mapped
addresses, budget handling, a real optional Capstone decode and fusion.
Real ECU validation, indirect control flow, lookup identification,
external axis linkage and C16x decoding remain open.

No original images, address maps, reference data, learned weights or
private evaluation inputs are published.
