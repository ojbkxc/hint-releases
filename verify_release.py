#!/usr/bin/env python3
"""Verify hint installer bytes against the SHA-256 manifest from a release."""
import argparse
from contextlib import contextmanager
import hashlib
import hmac
import os
from pathlib import Path
import re
import stat
import sys

MANIFEST = 'SHA256SUMS.txt'
MAX_MANIFEST = 64 * 1024
WINDOWS_DEVICES = {'con', 'prn', 'aux', 'nul'} | {
    f'{prefix}{number}' for prefix in ('com', 'lpt') for number in range(1, 10)
}
LINE = re.compile(
    r'([0-9a-f]{64})[ \t]+\*?([a-z0-9][a-z0-9_.-]{0,127}\.exe)',
    re.ASCII | re.IGNORECASE,
)
SHA256_HEX = re.compile(r'[0-9a-fA-F]{64}')
VERSION_NUMBER = r'(?:0|[1-9][0-9]{0,8})'
RELEASE_VERSION = re.compile(rf'v?({VERSION_NUMBER}\.{VERSION_NUMBER}\.{VERSION_NUMBER})')


def file_state(info):
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns)


@contextmanager
def open_regular(path):
    """Read a regular file and fail if it changes during verification."""
    initial = path.lstat()
    if not stat.S_ISREG(initial.st_mode):
        raise ValueError(f'{path.name}: not a regular file')
    flags = os.O_RDONLY | getattr(os, 'O_BINARY', 0)
    flags |= getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0)
    with open(path, 'rb', opener=lambda name, _: os.open(name, flags)) as stream:
        opened = os.fstat(stream.fileno())
        # Windows can report different file IDs for a path and a handle. Compare
        # each API's snapshot against itself after reading; use size across APIs.
        same_file = (opened.st_size == initial.st_size if os.name == 'nt'
                     else file_state(opened) == file_state(initial))
        if not stat.S_ISREG(opened.st_mode) or not same_file:
            raise ValueError(f'{path.name}: file changed before it could be read; retry')
        yield stream
        final = path.lstat()
        if (not stat.S_ISREG(final.st_mode) or file_state(final) != file_state(initial)
                or file_state(os.fstat(stream.fileno())) != file_state(opened)):
            raise ValueError(f'{path.name}: file changed during verification; retry')


def load_manifest(path):
    with open_regular(path) as stream:
        data = stream.read(MAX_MANIFEST + 1)
    if len(data) > MAX_MANIFEST:
        raise ValueError(f'{MANIFEST}: exceeds {MAX_MANIFEST} bytes')
    records = {}
    # Parse the same physical lines as the Windows checksum instructions.
    # splitlines() also accepts form feeds and Unicode separators.
    text = data.decode('utf-8-sig').replace('\r\n', '\n')
    for number, line in enumerate(text.split('\n'), 1):
        if not line.strip(' \t'):
            continue
        match = LINE.fullmatch(line)
        if not match:
            raise ValueError(f'{MANIFEST}:{number}: malformed checksum entry')
        digest, name = match.groups()
        key = name.lower()
        if key.split('.', 1)[0] in WINDOWS_DEVICES:
            raise ValueError(f'{MANIFEST}:{number}: reserved Windows filename')
        if key in records:
            raise ValueError(f'{MANIFEST}:{number}: duplicate installer name')
        records[key] = (name, digest.lower())
    if not records:
        raise ValueError(f'{MANIFEST}: contains no installer entries')
    return records


def sha256_file(path):
    digest = hashlib.sha256()
    with open_regular(path) as stream:
        # Reuse one buffer across the entire installer, including the short final read.
        block = memoryview(bytearray(1024 * 1024))
        count = stream.readinto(block)
        if not count:
            raise ValueError('installer is empty')
        while count:
            digest.update(block[:count])
            count = stream.readinto(block)
    return digest.hexdigest()



def parse_release_version(value):
    match = RELEASE_VERSION.fullmatch(value)
    if match is None:
        raise argparse.ArgumentTypeError('expected a stable release version, e.g. 1.2.16 or v1.2.16')
    return match.group(1)


def parse_expected_sha256(value):
    if SHA256_HEX.fullmatch(value) is None:
        raise argparse.ArgumentTypeError('expected exactly 64 hexadecimal characters')
    return value.lower()


def validate_release_layout(directory, version, records):
    """Require the exact two installer names used by stable hint releases."""
    alias = 'hint-latest-setup.exe'
    versioned = f'hint_{version}_x64-setup.exe'
    names = {alias, versioned}
    manifest_names = {name for name, _ in records.values()}
    if manifest_names != names:
        raise ValueError(f'{MANIFEST}: expected only {alias} and {versioned}')
    if not hmac.compare_digest(records[alias][1], records[versioned][1]):
        raise ValueError('latest alias and versioned installer have different manifest hashes')
    local_names = {path.name for path in directory.iterdir() if path.name.lower().endswith('.exe')}
    missing, unexpected = names - local_names, local_names - names
    if missing or unexpected:
        raise ValueError(
            f'unexpected release contents; missing: {sorted(missing)!r}; '
            f'unlisted installers: {sorted(unexpected)!r}'
        )


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path, help='folder containing SHA256SUMS.txt and download(s)')
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--file', action='append', default=[], metavar='NAME',
                      help='check only the named manifest entry (repeatable)')
    mode.add_argument('--release-version', type=parse_release_version, metavar='VERSION',
                      help='validate the complete stable release layout, then verify both installers')
    parser.add_argument('--expected-sha256', type=parse_expected_sha256, metavar='HASH',
                        help='also check a trusted SHA-256 for one --file or one --release-version')
    args = parser.parse_args(argv)
    if args.expected_sha256 is not None and not (len(args.file) == 1 or args.release_version):
        parser.error('--expected-sha256 requires exactly one --file or --release-version')
    try:
        records = load_manifest(args.directory / MANIFEST)
        if args.release_version:
            validate_release_layout(args.directory, args.release_version, records)
        if args.file:
            names = list(dict.fromkeys(name.lower() for name in args.file))
            if any(name not in records for name in names):
                raise ValueError('a requested installer is not listed in the manifest')
            records = [records[name] for name in names]
        else:
            records = list(records.values())
        if args.expected_sha256 is not None:
            for name, expected in records:
                if not hmac.compare_digest(args.expected_sha256, expected):
                    raise ValueError(f'{name}: manifest SHA-256 differs from the separately trusted SHA-256')
    except (OSError, ValueError) as exc:
        print(f'ERROR: {exc}', file=sys.stderr)
        return 2
    success = True
    for name, expected in records:
        try:
            observed = sha256_file(args.directory / name)
            if not hmac.compare_digest(expected, observed):
                raise ValueError('SHA-256 mismatch')
            print(f'OK: {name}')
        except (OSError, ValueError) as exc:
            print(f'FAIL: {name}: {exc}', file=sys.stderr)
            success = False
    return 0 if success else 1


if __name__ == '__main__':
    sys.exit(main())
