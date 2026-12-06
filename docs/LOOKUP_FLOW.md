# Bounded TriCore flow and reviewed lookup contracts (v0.16)

Install the optional Capstone 5.x dependency with python -m pip install ".[code]".

    from ecu_map_core import scan_tricore_flow, LookupContract, recover_lookup_maps, analyze_full

    evidence, flow = scan_tricore_flow(
        raw_binary, segments=private_segments, blocks=reviewed_basic_blocks)
    lookup = recover_lookup_maps(raw_binary, evidence, flow, reviewed_contracts)
    result = analyze_full(raw_binary, code_evidence=evidence,
                          flow=flow, lookup_contracts=reviewed_contracts)

Each block is a mapping with start/end file offsets and optional
function_address in CPU address space. Its entry, instruction boundaries,
mapping and absence of internal branch targets must be established by
the caller. The scanner starts each block with unknown register values.
It recognizes selected address construction, constant/register copies,
direct base+offset loads and stores, and direct CALL/CALLA operands.
Loads are represented as symbolic origins; the scanner does not assume
mutable RAM content or read runtime state. After a direct call it forgets
all previous registers and labels D2 as a possible ABI result. Stores
can retain that origin through supported copies. Unrecognized instructions
and unresolved control transfers stop the local trace. No branch joins,
loop execution, indirect calls, global bases, stack slots or automatically
discovered function ranges are supported. All references are hypotheses.

LookupContract binds a caller-reviewed callee address to distinct
payload/X/Y address registers, counted AxisProfile(s), and a packed
row-major payload type and byte order. Y is optional for curves. The
recovery checks known constants at the call, mapped ranges, nonconstant
monotonic axis records, finite payloads, non-overlap and resource limits.
This can derive a typed geometry not found by the independent shape
search. It does not infer the routine contract, prove interpolation,
recover units or name the function. No contracts are bundled.

The optional lookup stage preserves its original observations alongside
other candidates. The returned axis offsets denote values, with separate
axis header information. Region filtering now runs before constructing
external-axis user indices. The flow's incomplete status propagates to
the lookup and full analysis outputs. Neither the imported block metadata
nor contracts are independently authenticated.

Eight synthetic regressions cover register origins, boundaries, call
clobbering, real optional Capstone decoding, lookup axes, missing contracts,
budgets and pipeline integration. Real ECU call/lookup accuracy is unmeasured.

Architectural reference: ECU Studio AI main at
0df29ee6360f2efdfd195a058966ae7586e4c29c, core/tricore_refs.py and
core/tricore_flow.py. The independent implementation is not a port and
does not yet reproduce the upstream automatic routine-role discovery,
global-base recovery, relocation, prelookup or branch-aware dataflow.
Capstone's printed direct call operands are interpreted as absolute
addresses; see its TriCoreInstPrinter implementation and Infineon's
TriCore Embedded Applications Binary Interface manual.
Keep all original images, mappings, contracts and flow outputs private.

## Mapped lookup and local dependency hypotheses (v0.49)

`recover_mapped_lookups(segments, code_blocks, contracts)` accepts a
schema-1 mapped block document with image_sha256, address_kind
mapped_addresses and half-open blocks (start, end, function_address).
It uses the existing local TriCore decoder and reviewed LookupContract
roles, while preserving sparse mappings. Output includes CPU-addressed
payloads and axes, symbolic mapped memory inputs, local call-result
edges and result-store targets. Unresolved data stays unresolved. This
is not automatic ABI or interpolation recognition, branch-aware dataflow,
or verified dependencies. `recognize_unified(..., code_blocks=blocks,
lookup_contracts=contracts)` adds this stage separately from blind evidence.

Compact transport offsets preserve CPU parity even after odd-length segments.
Any inserted transport byte is unmapped and inaccessible to the decoder.
