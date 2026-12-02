"""Generated wheel metadata fixtures for the runtime inventory gate."""
import hashlib
import importlib.util
from pathlib import Path
import tempfile
import unittest
import zipfile

spec=importlib.util.spec_from_file_location("runtime_audit",Path(__file__).resolve().parents[1]/"tools"/"audit_runtime_wheelhouse.py")
audit=importlib.util.module_from_spec(spec);spec.loader.exec_module(audit)


class RuntimeAuditTests(unittest.TestCase):
    def test_inventory_and_hash_gate(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);wheel=root/"demo-1.0-py3-none-any.whl";lock=root/"runtime.lock"
            with zipfile.ZipFile(wheel,"w") as z:
                z.writestr("demo-1.0.dist-info/METADATA","Name: Demo\nVersion: 1.0\nLicense-Expression: MIT\nLicense-File: LICENSE\nLicense-File: NOTICE\n")
                z.writestr("demo-1.0.dist-info/licenses/LICENSE",b"generated")
                z.writestr("demo/native.so.1",b"generated")
            lock.write_text("demo==1.0 --hash=sha256:"+hashlib.sha256(wheel.read_bytes()).hexdigest()+"\n")
            out=audit.audit_runtime_wheelhouse(root,lock);r=out["wheels"][0]
            self.assertTrue(out["hashes_verified"]);self.assertFalse(out["third_party_legal_review"])
            self.assertEqual(r["missing_declared_license_files"],["NOTICE"])
            self.assertEqual(r["native_members"],["demo/native.so.1"])
            self.assertEqual(r["notice_inventory"][0]["path"],"demo-1.0.dist-info/licenses/LICENSE")
            lock.write_text("demo==1.0 --hash=sha256:"+"0"*64+"\n")
            with self.assertRaises(ValueError):audit.audit_runtime_wheelhouse(root,lock)


if __name__=="__main__":unittest.main()
