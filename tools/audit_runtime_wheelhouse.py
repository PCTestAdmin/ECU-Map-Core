"""Inspect only the locked third-party runtime wheels, before installation.

Reports metadata claims, notice paths/hashes and native members. This is
technical inventory evidence, not legal clearance or a complete native SBOM.
"""
import argparse
from email.parser import BytesParser
import hashlib
import json
from pathlib import Path
import re
import zipfile

PIN=re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)==([0-9][0-9A-Za-z.+!-]*) --hash=sha256:([0-9a-f]{64})$")


def normalize(name):
    return re.sub(r"[-_.]+","-",name).lower()


def parse_lock(path):
    pins={}
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        if not line or line.startswith("#"):continue
        match=PIN.fullmatch(line)
        if not match:raise ValueError("unlocked dependency line")
        name,version,digest=match.groups();name=normalize(name)
        if name in pins:raise ValueError("duplicate locked dependency")
        pins[name]=(version,digest)
    if not pins:raise ValueError("empty runtime lock")
    return pins


def audit_runtime_wheelhouse(directory,lock):
    pins=parse_lock(lock);seen=set();rows=[]
    wheels=sorted(Path(directory).glob("*.whl"))
    if len(wheels)!=len(pins):raise ValueError("unexpected runtime wheel count")
    for path in wheels:
        h=hashlib.sha256()
        with path.open("rb") as f:
            for chunk in iter(lambda:f.read(1024*1024),b""):h.update(chunk)
        digest=h.hexdigest()
        with zipfile.ZipFile(path) as z:
            names=z.namelist()
            if len(names)!=len(set(names)):raise ValueError("duplicate archive member")
            metadata=[n for n in names if re.fullmatch(r"[^/]+\.dist-info/METADATA",n)]
            if len(metadata)!=1:raise ValueError("missing or ambiguous wheel metadata")
            m=BytesParser().parsebytes(z.read(metadata[0]))
            name=normalize(m.get("Name",""));version=m.get("Version")
            if name in seen or pins.get(name)!=(version,digest):
                raise ValueError("wheel does not match exact runtime lock: "+path.name)
            seen.add(name)
            prefix=metadata[0].removesuffix("METADATA")
            declared=m.get_all("License-File",[])
            notices=[]
            for n in names:
                if n.endswith("/"):continue
                basename=n.rsplit("/",1)[-1].lower()
                if n.startswith(prefix+"licenses/") or any(basename.startswith(s) for s in ("license","licence","copying","notice","copyright","third_party","third-party","authors")):
                    notices.append(dict(path=n,sha256=hashlib.sha256(z.read(n)).hexdigest()))
            missing=[]
            for n in declared:
                if prefix+"licenses/"+n not in names and prefix+n not in names:missing.append(n)
            native=[n for n in names if not n.endswith("/") and re.search(r"\.(?:pyd|dll|dylib|a|lib|so)(?:\.[0-9]+)*$",n,re.I)]
            rows.append(dict(name=name,version=version,filename=path.name,sha256=digest,
                             license_expression=m.get("License-Expression"),
                             license_metadata=m.get("License"),license_classifiers=[c for c in m.get_all("Classifier",[]) if c.startswith("License ::")],
                             declared_license_files=declared,missing_declared_license_files=missing,
                             notice_inventory=notices,native_members=native,
                             requires_dist=m.get_all("Requires-Dist",[])))
    if seen!=set(pins):raise ValueError("missing locked runtime wheel")
    return dict(schema_version=1,scope="locked_third_party_runtime_wheels",
                wheel_count=len(rows),hashes_verified=True,wheels=rows,
                third_party_legal_review=False)


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("directory");p.add_argument("lock")
    args=p.parse_args()
    print(json.dumps(audit_runtime_wheelhouse(args.directory,args.lock),sort_keys=True,indent=2))
