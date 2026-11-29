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
