"""Audit only the SDK wheel, not the combined dependency wheelhouse."""
from email.parser import BytesParser
from pathlib import Path
import hashlib
import base64
import csv
import io
import stat
import json
import re
import sys
import zipfile


def audit_wheel(wheel,root):
    root=Path(root);wheel=Path(wheel)
    expected={p.relative_to(root/"src").as_posix():p for p in (root/"src"/"ecu_map_core").rglob("*.py")}
    if not expected or any(p.is_symlink() for p in expected.values()):
        raise ValueError("invalid source inventory")
    with zipfile.ZipFile(wheel) as z:
        members=z.namelist()
        if len(members)!=len(set(members)):
            raise ValueError("duplicate wheel member")
        for member in z.infolist():
            mode=(member.external_attr>>16)&0o170000
            if member.is_dir() or mode not in (0,stat.S_IFREG):
                raise ValueError("nonregular wheel member: "+member.filename)
        infos={n.split("/")[0] for n in members if "/" in n and n.split("/")[0].endswith(".dist-info")}
        if len(infos)!=1:raise ValueError("expected exactly one dist-info directory")
        info=next(iter(infos))
        if not re.fullmatch(r"ecu_map_core-[0-9][A-Za-z0-9._+!-]*\.dist-info",info):
            raise ValueError("unexpected distribution name")
        required={"METADATA","WHEEL","RECORD","entry_points.txt","top_level.txt","licenses/LICENSE","licenses/NOTICE"}
        allowed=set(expected)|{info+"/"+n for n in required}
        if set(members)!=allowed:
            raise ValueError("wheel inventory mismatch: unexpected="+repr(sorted(set(members)-allowed))+
                             " missing="+repr(sorted(allowed-set(members))))
        for n,p in expected.items():
            if z.read(n)!=p.read_bytes():raise ValueError("source member mismatch: "+n)
        for n in ("LICENSE","NOTICE"):
            if z.read(info+"/licenses/"+n)!=(root/n).read_bytes():
                raise ValueError("license notice mismatch: "+n)
        record_name=info+"/RECORD"
        records={}
        for row in csv.reader(io.StringIO(z.read(record_name).decode("utf-8"),newline="")):
            if len(row)!=3 or row[0] in records:raise ValueError("invalid or duplicate RECORD row")
            records[row[0]]=row[1:]
        if set(records)!=allowed:raise ValueError("RECORD inventory mismatch")
        if records[record_name]!=["",""]:raise ValueError("RECORD self-entry must be unhashed")
        for n in allowed-{record_name}:
            raw=z.read(n)
            digest=base64.urlsafe_b64encode(hashlib.sha256(raw).digest()).decode("ascii").rstrip("=")
            if records[n]!=["sha256="+digest,str(len(raw))]:
                raise ValueError("RECORD hash or size mismatch: "+n)
        metadata=BytesParser().parsebytes(z.read(info+"/METADATA"))
        if metadata["Name"]!="ecu-map-core" or metadata["License-Expression"]!="GPL-3.0-only" or set(metadata.get_all("License-File",[]))!={"LICENSE","NOTICE"}:
            raise ValueError("license metadata mismatch")
        if any("extra ==" not in dep for dep in metadata.get_all("Requires-Dist",[])):
            raise ValueError("unexpected mandatory runtime dependency")
        if "Root-Is-Purelib: true" not in z.read(info+"/WHEEL").decode():
            raise ValueError("SDK wheel is not pure Python")
    return dict(wheel=wheel.name,sha256=hashlib.sha256(wheel.read_bytes()).hexdigest(),
                python_members=len(expected),total_members=len(members),
                license_expression="GPL-3.0-only",scope="SDK wheel inventory only",
                record_hashes_verified=True,third_party_legal_review=False)


if __name__=="__main__":
    if len(sys.argv)!=2:raise SystemExit("usage: audit_sdk_wheel.py SDK_WHEEL")
    print("SDK_WHEEL_AUDIT",json.dumps(audit_wheel(sys.argv[1],Path(__file__).resolve().parents[1]),sort_keys=True))
