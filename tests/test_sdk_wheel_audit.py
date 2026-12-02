"""Synthetic SDK-wheel inventory and integrity gate tests."""
import base64
import csv
import hashlib
import importlib.util
import io
from pathlib import Path
import tempfile
import unittest
import zipfile

spec=importlib.util.spec_from_file_location("wheel_audit",Path(__file__).resolve().parents[1]/"tools"/"audit_sdk_wheel.py")
audit=importlib.util.module_from_spec(spec);spec.loader.exec_module(audit)


class WheelAuditTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name);pkg=self.root/"src"/"ecu_map_core";pkg.mkdir(parents=True)
        (pkg/"__init__.py").write_bytes(b"# generated\n")
        for n in ("LICENSE","NOTICE"):(self.root/n).write_bytes(n.encode())
        self.info="ecu_map_core-1.0.dist-info/"
        self.files={"ecu_map_core/__init__.py":b"# generated\n"}
        self.files.update({self.info+k:v for k,v in {
            "METADATA":b"Name: ecu-map-core\nLicense-Expression: GPL-3.0-only\nLicense-File: LICENSE\nLicense-File: NOTICE\n",
            "WHEEL":b"Root-Is-Purelib: true\n",
            "entry_points.txt":b"","top_level.txt":b"ecu_map_core\n",
            "licenses/LICENSE":b"LICENSE","licenses/NOTICE":b"NOTICE"}.items()})

    def wheel(self,*,mutate=None,extra=False,symlink=False):
        files=dict(self.files);rec=self.info+"RECORD"
        if extra:files["unexpected.bin"]=b"generated"
        entries=[[n,"sha256="+base64.urlsafe_b64encode(hashlib.sha256(v).digest()).decode().rstrip("="),str(len(v))] for n,v in files.items()]
        entries.append([rec,"",""])
        if mutate:mutate(entries)
        buf=io.StringIO();csv.writer(buf).writerows(entries);files[rec]=buf.getvalue().encode()
        wheel=self.root/"sdk.whl"
        with zipfile.ZipFile(wheel,"w") as z:
            for n,v in files.items():
                if symlink and n=="ecu_map_core/__init__.py":
                    info=zipfile.ZipInfo(n);info.create_system=3;info.external_attr=0o120777<<16
                    z.writestr(info,v)
                else:z.writestr(n,v)
        return wheel

    def test_inventory_and_record(self):
        self.assertTrue(audit.audit_wheel(self.wheel(),self.root)["record_hashes_verified"])
        for mutate in (lambda r:r.pop(0),lambda r:r.append(r[0]),lambda r:r[0].__setitem__(1,"sha256=bad"),
                       lambda r:r[0].__setitem__(2,"0"),lambda r:r[-1].__setitem__(1,"sha256=bad")):
            with self.assertRaises(ValueError):audit.audit_wheel(self.wheel(mutate=mutate),self.root)
        with self.assertRaises(ValueError):audit.audit_wheel(self.wheel(extra=True),self.root)
        with self.assertRaises(ValueError):audit.audit_wheel(self.wheel(symlink=True),self.root)


if __name__=="__main__":unittest.main()
