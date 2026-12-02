# Export resolved static data references for ECU Map Core.
# @category ECU Map Core
# Run locally in Ghidra's Python (Jython) scripting environment.
# This export is PRIVATE. It must never be committed.

import hashlib
import json

MAX_REFS = 500000

raw_file = askFile("Original raw binary used by the host", "Open")
base = askAddress("Mapping", "Address corresponding to file offset zero")
space = base.getAddressSpace()
if space.getAddressableUnitSize() != 1:
    raise ValueError("Only byte-addressed mappings are supported")
base_offset = base.getOffset()
size = raw_file.length()
if base_offset < 0 or size <= 0 or base_offset + size >= 2**63:
    raise ValueError("Unsupported mapped image range")

# Compare every file byte against the loaded program memory. A mismatched
# or patched import is rejected. One contiguous mapping only in this script.
digest = hashlib.sha256()
with open(raw_file.getAbsolutePath(), "rb") as stream:
    pos = 0
    while pos < size:
        monitor.checkCancelled()
        chunk = stream.read(min(65536, size-pos))
        if not chunk:
            raise ValueError("Input changed during verification")
        loaded = "".join(chr(int(v) & 255) for v in getBytes(base.add(pos), len(chunk)))
        if chunk != loaded:
            raise ValueError("Raw image does not match loaded program memory")
        digest.update(chunk)
        pos += len(chunk)
    if stream.read(1):
        raise ValueError("Input changed during verification")

def mapped(address):
    return (address is not None and address.getAddressSpace() == space and
            base_offset <= address.getOffset() < base_offset+size)

refs = set()
complete = True
instructions = currentProgram.getListing().getInstructions(True)
while instructions.hasNext():
    monitor.checkCancelled()
    instruction = instructions.next()
    source = instruction.getAddress()
    if not mapped(source):
        continue
    function = getFunctionContaining(source)
    entry = function.getEntryPoint() if function is not None else None
    function_address = entry.getOffset() if mapped(entry) else None
    for ref in getReferencesFrom(source):
        target = ref.getToAddress()
        rt = ref.getReferenceType()
        if not mapped(target) or not rt.isData():
            continue
        kind = ("read_write" if rt.isRead() and rt.isWrite() else
                "read" if rt.isRead() else "write" if rt.isWrite() else "data")
        refs.add((source.getOffset(),target.getOffset(),kind,function_address))
        if len(refs) >= MAX_REFS:
            complete = False
            break
    if not complete:
        break

document = {
    "schema_version": 1,
    "firmware_sha256": digest.hexdigest(),
    "architecture": str(currentProgram.getLanguageID()),
    "segments": [{"file_offset":0,"address":base_offset,"size":size}],
    "references": [{"source":s,"target":t,"kind":k,"function":f}
                   for s,t,k,f in sorted(refs,key=lambda r:(r[0],r[1],r[2],-1 if r[3] is None else r[3]))],
    "complete": complete
}
output = askFile("Save private cross-reference export outside the repository", "Save")
with open(output.getAbsolutePath(), "w") as stream:
    json.dump(document,stream,indent=2)
print("Exported %d static references; keep this file private." % len(refs))
