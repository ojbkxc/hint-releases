#!/usr/bin/env python3
"""Verify hint installer bytes against the SHA-256 manifest from a release."""
import argparse
import hashlib
import hmac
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
VERSION_NUMBER = r'(?:0|[1-9][0-9]{0,8})'
RELEASE_VERSION = re.compile(rf'v?({VERSION_NUMBER}\.{VERSION_NUMBER}\.{VERSION_NUMBER})')


def open_regular(path):
    """Do not follow symlinks or block on a special file in the download folder."""
    if not stat.S_ISREG(path.lstat().st_mode):
        raise ValueError(f'{path.name}: not a regular file')
    return path.open('rb')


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
        block = stream.read(1024 * 1024)
        if not block:
            raise ValueError('installer is empty')
        while block:
            digest.update(block)
            block = stream.read(1024 * 1024)
    return digest.hexdigest()



def parse_release_version(value):
    match = RELEASE_VERSION.fullmatch(value)
    if match is None:
        raise argparse.ArgumentTypeError('expected a stable release version, e.g. 1.2.16 or v1.2.16')
    return match.group(1)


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
    args = parser.parse_args(argv)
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
