"""Consistency of the platform runtime dependency locks used by offline CI."""
import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
LOCKS = {
    'linux': ROOT / 'requirements' / 'offline-linux-py312.lock',
    'windows': ROOT / 'requirements' / 'offline-windows-py312.lock',
}
LINE = re.compile(r'^([A-Za-z0-9][A-Za-z0-9._-]*)==([0-9][0-9A-Za-z.+!-]*) --hash=sha256:([0-9a-f]{64})$')


def parse(path):
    pins = {}
    for number, line in enumerate(path.read_text(encoding='utf-8').splitlines(), 1):
        if not line or line.startswith('#'):
            continue
        m = LINE.match(line)
        if not m:
            raise ValueError(f'{path.name}:{number}: not "name==version --hash=sha256:<64 hex>"')
        name = re.sub(r'[-_.]+', '-', m.group(1)).lower()
        if name in pins:
            raise ValueError(f'{path.name}:{number}: duplicate pin {name}')
        pins[name] = (m.group(2), m.group(3))
    return pins


class DependencyLockTests(unittest.TestCase):
    def test_every_lock_line_is_an_exact_hashed_pin(self):
        for platform, path in LOCKS.items():
            with self.subTest(platform=platform):
                self.assertTrue(parse(path))

    def test_platform_locks_pin_identical_versions(self):
        linux, windows = (parse(LOCKS[p]) for p in ('linux', 'windows'))
        self.assertEqual({k: v[0] for k, v in linux.items()},
                         {k: v[0] for k, v in windows.items()})

    def test_parser_rejects_unhashed_ranges_and_duplicates(self):
        import tempfile
        bad = ['numpy>=2', 'numpy==2.5.5', 'numpy==2.5.5 --hash=sha256:abc',
               'numpy==2.5.5 --hash=sha256:' + 'a' * 64 + '\nNumPy==2.5.5 --hash=sha256:' + 'b' * 64]
        for text in bad:
            with self.subTest(text=text), tempfile.TemporaryDirectory() as d:
                p = pathlib.Path(d) / 'x.lock'
                p.write_text(text + '\n', encoding='utf-8')
                with self.assertRaises(ValueError):
                    parse(p)


if __name__ == '__main__':
    unittest.main()
