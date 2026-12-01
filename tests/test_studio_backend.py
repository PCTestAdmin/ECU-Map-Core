import unittest
from unittest.mock import patch
from importlib.metadata import PackageNotFoundError
from ecu_map_core.studio_backend import recognize


class BackendGuardTests(unittest.TestCase):
    def test_missing_dependency_fails_closed(self):
        with patch("ecu_map_core.studio_backend.version",side_effect=PackageNotFoundError):
            with self.assertRaisesRegex(RuntimeError,"dependency missing"):
                recognize(b"test")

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
