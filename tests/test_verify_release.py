import hashlib
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

from verify_release import open_regular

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

    def test_hashes_exact_blocks_and_short_last_read(self):
        block = b'a' * (1024 * 1024)
        for tail in (b'', b'xyz'):
            with self.subTest(tail=tail):
                payload = block + block + tail
                self.asset.write_bytes(payload)
                digest = hashlib.sha256(payload).hexdigest()
                self.manifest.write_text(f'{digest}  {self.asset.name}\n')
                result = self.verify()
                self.assertEqual(result.returncode, 0, result.stderr)
                self.asset.write_bytes(payload[:-1] + b'!')
                self.assertEqual(self.verify().returncode, 1)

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

    def test_empty_payload_is_not_a_verified_installer_even_with_matching_hash(self):
        digest = hashlib.sha256(b'').hexdigest()
        self.asset.write_bytes(b'')
        self.manifest.write_text(f'{digest}  {self.asset.name}\n')
        self.create_versioned_asset(payload=b'')
        for args in (('--file', self.asset.name), ('--release-version', '1.2.16')):
            with self.subTest(args=args):
                result = self.verify(*args)
                self.assertEqual(result.returncode, 1)
                self.assertIn('installer is empty', result.stderr)

    def test_manifest_rejects_non_line_break_separators(self):
        for separator in ('\x0b', '\x0c', '\u2028', '\u2029'):
            with self.subTest(separator=separator):
                self.manifest.write_text(f'{SUM}  {self.asset.name}{separator}{SUM}  versioned.exe\n',
                                         encoding='utf-8')
                self.assertEqual(self.verify('--file', self.asset.name).returncode, 2)

    def test_missing_asset(self):
        self.asset.unlink()
        self.assertEqual(self.verify().returncode, 1)

    def test_unlisted_selection(self):
        self.assertEqual(self.verify('--file', 'different.exe').returncode, 2)

    def test_expected_sha256_rejects_different_manifest_even_when_payload_matches(self):
        self.assertEqual(self.verify('--file', self.asset.name).returncode, 0)
        result = self.verify('--file', self.asset.name, '--expected-sha256', 'a' * 64)
        self.assertEqual(result.returncode, 2)
        self.assertIn('manifest SHA-256 differs', result.stderr)
        self.assertNotIn('OK:', result.stdout)
        self.assertEqual(
            self.verify('--file', self.asset.name, '--expected-sha256', SUM.upper()).returncode, 0,
        )

    def test_expected_sha256_binds_both_release_assets_and_still_checks_bytes(self):
        versioned = self.create_versioned_asset()
        args = ('--release-version', 'v1.2.16', '--expected-sha256', SUM)
        self.assertEqual(self.verify(*args).stdout.count('OK:'), 2)
        versioned.write_bytes(b'not the verified payload')
        result = self.verify(*args)
        self.assertEqual(result.returncode, 1)
        self.assertIn('SHA-256 mismatch', result.stderr)

    def test_expected_sha256_rejects_invalid_digest_and_ambiguous_selection(self):
        for args in (('--expected-sha256', SUM),
                     ('--expected-sha256', 'x' * 64, '--file', self.asset.name),
                     ('--expected-sha256', SUM, '--file', self.asset.name, '--file', 'versioned.exe')):
            with self.subTest(args=args):
                self.assertEqual(self.verify(*args).returncode, 2)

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

    def create_versioned_asset(self, payload=PAYLOAD, version='1.2.16'):
        versioned = self.folder / f'hint_{version}_x64-setup.exe'
        versioned.write_bytes(payload)
        digest = hashlib.sha256(payload).hexdigest()
        with self.manifest.open('a', encoding='utf-8') as handle:
            handle.write(f'{digest}  {versioned.name}\n')
        return versioned

    def test_release_gate_verifies_both_assets(self):
        self.create_versioned_asset()
        for version in ('1.2.16', 'v1.2.16'):
            with self.subTest(version=version):
                result = self.verify('--release-version', version)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout.count('OK:'), 2)

    def test_release_gate_rejects_nonidentical_alias_even_if_hashes_match(self):
        self.create_versioned_asset(payload=b'another individually valid installer')
        self.assertEqual(self.verify().returncode, 0)
        result = self.verify('--release-version', '1.2.16')
        self.assertEqual(result.returncode, 2)
        self.assertIn('different manifest hashes', result.stderr)

    def test_release_gate_rejects_wrong_version(self):
        self.create_versioned_asset(version='1.2.15')
        result = self.verify('--release-version', '1.2.16')
        self.assertEqual(result.returncode, 2)
        self.assertIn('hint_1.2.16_x64-setup.exe', result.stderr)

    def test_release_gate_rejects_stale_unlisted_installer_or_missing_asset(self):
        versioned = self.create_versioned_asset()
        old = self.folder / 'hint_1.2.15_x64-setup.EXE'
        old.write_bytes(PAYLOAD)
        versioned.unlink()
        result = self.verify('--release-version', '1.2.16')
        self.assertEqual(result.returncode, 2)
        self.assertIn("unlisted installers: ['hint_1.2.15_x64-setup.EXE']", result.stderr)
        self.assertIn("missing: ['hint_1.2.16_x64-setup.exe']", result.stderr)

    def test_release_gate_checks_payload_after_matching_manifest(self):
        versioned = self.create_versioned_asset()
        versioned.write_bytes(b'tampered')
        result = self.verify('--release-version', '1.2.16')
        self.assertEqual(result.returncode, 1)
        self.assertIn('SHA-256 mismatch', result.stderr)

    def test_release_gate_rejects_invalid_options(self):
        for args in (('--release-version', '../1.2.16'), ('--release-version', '1.2.16-rc.1'),
                     ('--release-version', '1.2.16', '--file', self.asset.name)):
            with self.subTest(args=args):
                self.assertEqual(self.verify(*args).returncode, 2)

    def test_symlink_asset(self):
        target = self.folder / 'target.exe'
        self.asset.rename(target)
        try:
            self.asset.symlink_to(target)
        except (NotImplementedError, OSError) as exc:
            self.skipTest(f'symlinks unavailable: {exc}')
        self.assertEqual(self.verify().returncode, 1)

    def test_open_regular_rejects_download_that_changes_during_read(self):
        with self.assertRaisesRegex(ValueError, 'file changed during verification'):
            with open_regular(self.asset) as stream:
                self.assertEqual(stream.read(), PAYLOAD)
                with self.asset.open('ab') as download:
                    download.write(b'more bytes from a download still in progress')

    def test_symlink_manifest(self):
        target = self.folder / 'another-manifest.txt'
        self.manifest.rename(target)
        try:
            self.manifest.symlink_to(target)
        except (NotImplementedError, OSError) as exc:
            self.skipTest(f'symlinks unavailable: {exc}')
        self.assertEqual(self.verify().returncode, 2)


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

            asset.write_bytes(b'')
            manifest.write_text(f'{hashlib.sha256(b"").hexdigest()}  {asset.name}\n', encoding='utf-8')
            empty = run()
            self.assertNotEqual(empty.returncode, 0)
            self.assertIn('Expected a nonempty installer file', empty.stderr)


if __name__ == '__main__':
    unittest.main()
