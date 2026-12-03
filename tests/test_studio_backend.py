import unittest
from unittest.mock import patch
from importlib.metadata import PackageNotFoundError
from ecu_map_core.studio_backend import recognize


class BackendGuardTests(unittest.TestCase):
    def test_missing_dependency_fails_closed(self):
        with patch("ecu_map_core.studio_backend.version",side_effect=PackageNotFoundError):
            with self.assertRaisesRegex(RuntimeError,"dependency missing"):
                recognize(b"test")

    def test_stable_version_only(self):
        from ecu_map_core.studio_backend import _installed_version
        with patch("ecu_map_core.studio_backend.version",return_value="1.21.0"):
            self.assertEqual(_installed_version(),"1.21.0")
        for old in ("1.21.0rc2","1.21.0-rc2","1.21.1"):
            with patch("ecu_map_core.studio_backend.version",return_value=old):
                with self.assertRaises(RuntimeError):_installed_version()

    def test_wrong_version(self):
        with patch("ecu_map_core.studio_backend.version",return_value="0.1"):
            with self.assertRaisesRegex(RuntimeError,"Unsupported"):
                recognize(b"test")

    def test_invalid_inputs(self):
        for data in (b"",bytearray(b"test"),None):
            with self.assertRaises(ValueError):
                recognize(data)
        with self.assertRaises(TypeError):
            recognize(b"test",use_definitions="yes")

    def test_provenance_and_actual_image(self):
        from ecu_map_core.studio_backend import installed_source_provenance, _check_read_only, BASELINE_COMMIT
        from unittest.mock import Mock
        import json
        dist=Mock()
        for commit,status in [(BASELINE_COMMIT,"recorded_pin_matches"),("0"*40,"recorded_source_differs")]:
            dist.read_text.return_value=json.dumps({"url":"https://github.com/PCTestAdmin/ECU-Studio-AI.git","vcs_info":{"vcs":"git","commit_id":commit}})
            with patch("ecu_map_core.studio_backend.distribution",return_value=dist):
                self.assertEqual(installed_source_provenance()["status"],status)
                self.assertIsNone(installed_source_provenance()["verified_installed_commit"])
        image=Mock(dirty_bytes=0);image.materialize.return_value=b"changed"
        with self.assertRaisesRegex(RuntimeError,"image changed"):
            _check_read_only(image,b"original")
        image.dirty_bytes=1;image.materialize.return_value=b"original"
        with self.assertRaises(RuntimeError): _check_read_only(image,b"original")
        image.dirty_bytes=0;_check_read_only(image,b"original")

    def test_stable_wheel_exact_known_omissions(self):
        import tempfile
        from pathlib import Path
        from hashlib import sha1
        from types import SimpleNamespace
        from ecu_map_core.studio_backend import verify_installed_source
        from ecu_map_core.studio_manifest import STABLE_WHEEL_OMISSIONS
        raw=b"# generated\n"
        blob=sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()
        manifest={n:blob for n in {"__init__.py","recognition/data/ecu_support.json"}|STABLE_WHEEL_OMISSIONS}
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);origin=root/"__init__.py"
            def write(n):
                p=root/n;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(raw)
            for n in set(manifest)-STABLE_WHEEL_OMISSIONS:write(n)
            with patch("ecu_map_core.studio_backend.find_spec",return_value=SimpleNamespace(origin=str(origin))), patch("ecu_map_core.studio_manifest.BASELINE_PACKAGE_BLOBS",manifest):
                out=verify_installed_source()
                self.assertEqual(out["status"],"package_tree_matches")
                self.assertEqual(out["verification_scope"],"pinned_stable_wheel")
                self.assertEqual(out["known_wheel_omissions"],sorted(STABLE_WHEEL_OMISSIONS))
                self.assertEqual(out["checked_files"],2)
                one,two=sorted(STABLE_WHEEL_OMISSIONS)
                write(one)
                self.assertEqual(verify_installed_source()["status"],"package_tree_mismatch")
                write(two)
                self.assertEqual(verify_installed_source()["verification_scope"],"full_package_tree")
                (root/"recognition/data/ecu_support.json").unlink()
                self.assertEqual(verify_installed_source()["status"],"package_tree_mismatch")
                write("recognition/data/ecu_support.json")
                (root/one).write_bytes(b"modified")
                self.assertEqual(verify_installed_source()["status"],"package_tree_mismatch")
                write(one);write("unexpected.bin")
                self.assertEqual(verify_installed_source()["status"],"package_tree_mismatch")

    def test_package_tree_detects_same_version_changed_bytes(self):
        import tempfile
        from pathlib import Path
        from hashlib import sha1
        from types import SimpleNamespace
        from ecu_map_core.studio_backend import verify_installed_source
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/"__init__.py"
            raw=b"# original\n"
            path.write_bytes(raw)
            manifest={"__init__.py":sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}
            with patch("ecu_map_core.studio_backend.find_spec",return_value=SimpleNamespace(origin=str(path))), patch("ecu_map_core.studio_manifest.BASELINE_PACKAGE_BLOBS",manifest):
                self.assertEqual(verify_installed_source()["status"],"package_tree_matches")
                path.write_bytes(b"# modified\n")
                self.assertEqual(verify_installed_source()["status"],"package_tree_mismatch")
