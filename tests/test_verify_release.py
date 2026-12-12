import hashlib
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

VERIFIER = Path(__file__).resolve().parents[1] / 'verify_release.py'
PAYLOAD = b'not an installer; never executed\n'
SUM = hashlib.sha256(PAYLOAD).hexdigest()


class VerifierTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.folder = Path(temp.name)
        self.asset = self.folder / 'hint-latest-setup.exe'
        self.asset.write_bytes(PAYLOAD)
        self.manifest = self.folder / 'SHA256SUMS.txt'
        self.manifest.write_text(f'{SUM}  {self.asset.name}\n', encoding='utf-8')

    def verify(self, *args):
        return subprocess.run(
            [sys.executable, str(VERIFIER), str(self.folder), *args],
            capture_output=True, text=True, check=False,
        )

    def test_valid_single(self):
        result = self.verify()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(f'OK: {self.asset.name}', result.stdout)

    def test_bom_crlf_binary_marker_and_uppercase_hash(self):
        self.manifest.write_bytes(f'\ufeff{SUM.upper()} *{self.asset.name}\r\n'.encode())
        self.assertEqual(self.verify().returncode, 0)

    def test_all_vs_explicit_download(self):
        self.manifest.write_text(f'{SUM}  {self.asset.name}\n{SUM}  versioned.exe\n')
        self.assertEqual(self.verify().returncode, 1)
        self.assertEqual(self.verify('--file', self.asset.name.upper()).returncode, 0)

    def test_corrupt_asset(self):
        self.asset.write_bytes(b'corrupted')
        result = self.verify()
        self.assertEqual(result.returncode, 1)
        self.assertIn('SHA-256 mismatch', result.stderr)

    def test_missing_asset(self):
        self.asset.unlink()
        self.assertEqual(self.verify().returncode, 1)

    def test_unlisted_selection(self):
        self.assertEqual(self.verify('--file', 'different.exe').returncode, 2)

    def test_no_manifest(self):
        self.manifest.unlink()
        self.assertEqual(self.verify().returncode, 2)

    def test_manifest_entries_reject_paths_and_device_names(self):
        for name in ('../file.exe', '/file.exe', 'sub/file.exe', r'sub\file.exe',
                     'C:bad.exe', 'NUL.exe', 'com1.aux.exe', 'good.exe:stream'):
            with self.subTest(name=name):
                self.manifest.write_text(f'{SUM}  {name}\n')
                self.assertEqual(self.verify().returncode, 2)

    def test_case_insensitive_duplicate_names(self):
        self.manifest.write_text(f'{SUM}  {self.asset.name}\n{SUM}  {self.asset.name.upper()}\n')
        self.assertEqual(self.verify().returncode, 2)

    def test_empty_malformed_invalid_encoding_and_oversized_manifest(self):
        for data in (b'', b'0  invalid.exe', b'\xff\xfe', b'\n' * (64 * 1024 + 1)):
            with self.subTest(length=len(data)):
                self.manifest.write_bytes(data)
                self.assertEqual(self.verify().returncode, 2)

    def test_symlink_asset(self):
        target = self.folder / 'target.exe'
        self.asset.rename(target)
        try:
            self.asset.symlink_to(target)
        except (NotImplementedError, OSError) as exc:
            self.skipTest(f'symlinks unavailable: {exc}')
        self.assertEqual(self.verify().returncode, 1)


class PowerShellInstructionsTests(unittest.TestCase):
    def test_readme_checksum_command(self):
        shell = shutil.which('pwsh') or shutil.which('powershell')
        if not shell:
            self.skipTest('PowerShell is not installed')
        readme = VERIFIER.with_name('README.md').read_text(encoding='utf-8')
        command = re.search(r'```powershell\n(.*?)```', readme, flags=re.S).group(1)
        with tempfile.TemporaryDirectory() as name:
            folder = Path(name)
            asset = folder / 'hint-latest-setup.exe'
            manifest = folder / 'SHA256SUMS.txt'
            asset.write_bytes(PAYLOAD)
            first = f'{SUM}  {asset.name}\n'
            manifest.write_text(first, encoding='utf-8')

            def run():
                return subprocess.run(
                    [shell, '-NoProfile', '-NonInteractive', '-Command', command],
                    cwd=folder, capture_output=True, text=True, check=False,
                )

            valid = run()
            self.assertEqual(valid.returncode, 0, valid.stderr)
            self.assertIn('OK: hint-latest-setup.exe', valid.stdout)

            asset.write_bytes(b'tampered')
            invalid = run()
            self.assertNotEqual(invalid.returncode, 0)
            self.assertIn('SHA-256 mismatch', invalid.stderr)

            manifest.write_text(first * 2, encoding='utf-8')
            duplicate = run()
            self.assertNotEqual(duplicate.returncode, 0)
            self.assertIn('Expected exactly one checksum entry', duplicate.stderr)


if __name__ == '__main__':
    unittest.main()
