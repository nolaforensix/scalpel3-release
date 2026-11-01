#!/usr/bin/env python3
"""Check FAAD's validation interface or build a private, pinned static library."""
import argparse
import hashlib
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import sys
import tarfile
import tempfile
import urllib.request

VERSION = '2.11.4'
SHA256 = 'ee479ccbae4a8387ab696e6f21a481bd83fe3881471cafa81b4ae59d7d3aed43'
URL = f'https://codeload.github.com/knik0/faad2/tar.gz/refs/tags/{VERSION}'
PROBE = Path(__file__).resolve().with_name('faad_validation_probe.c')


def check(prefix=None):
    with tempfile.TemporaryDirectory(prefix='scalpel-faad-probe-') as temporary:
        binary = Path(temporary) / 'probe'
        command = shlex.split(os.environ.get('CC', 'cc'))
        if prefix:
            command += ['-I' + str(prefix / 'include')]
        for variable in ('CPPFLAGS', 'CFLAGS'):
            command += shlex.split(os.environ.get(variable, ''))
        command += [str(PROBE), '-o', str(binary)]
        command += shlex.split(os.environ.get('LDFLAGS', ''))
        command += [str(prefix / 'lib/libfaad.a')] if prefix else ['-lfaad']
        command += ['-lm'] + shlex.split(os.environ.get('LIBS', ''))
        compiled = subprocess.run(command, capture_output=True, text=True)
        if compiled.returncode:
            print(compiled.stdout + compiled.stderr, end='')
            return False
        return subprocess.run([str(binary)], timeout=30).returncode == 0


def build(prefix, archive=None):
    if prefix.exists():
        marker = prefix / 'SOURCE_SHA256'
        if (marker.is_file() and marker.read_text().strip() == SHA256
                and (prefix / 'lib/libfaad.a').is_file() and check(prefix)):
            print(f'FAAD2: reusing qualified private library at {prefix}.')
            return
        raise RuntimeError(f'Refusing to replace existing directory {prefix}; choose a new prefix.')
    prefix.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='.faad-build-', dir=prefix.parent) as temporary:
        work = Path(temporary)
        source_archive = work / 'source.tar.gz'
        if archive:
            shutil.copyfile(archive, source_archive)
        else:
            print(f'FAAD2: downloading pinned {VERSION} source.', flush=True)
            with urllib.request.urlopen(URL, timeout=60) as response, source_archive.open('wb') as out:
                total = 0
                while chunk := response.read(1024 * 1024):
                    total += len(chunk)
                    if total > 16 * 1024 * 1024:
                        raise RuntimeError('FAAD2 archive exceeds size limit.')
                    out.write(chunk)
        if hashlib.sha256(source_archive.read_bytes()).hexdigest() != SHA256:
            raise RuntimeError('FAAD2 source checksum mismatch; nothing installed.')
        source_root = f'faad2-{VERSION}'
        with tarfile.open(source_archive, 'r:gz') as archive_file:
            members = archive_file.getmembers()
            if sum(member.size for member in members) > 64 * 1024 * 1024:
                raise RuntimeError('FAAD2 expanded archive exceeds size limit.')
            for member in members:
                path = Path(member.name)
                if (path.is_absolute() or '..' in path.parts or not path.parts
                        or path.parts[0] != source_root or not (member.isdir() or member.isfile())):
                    raise RuntimeError('Unexpected FAAD2 archive entry.')
            archive_file.extractall(work, members=members)
        source = work / source_root
        build_dir = work / 'build'
        subprocess.run(['cmake', '-S', str(source), '-B', str(build_dir),
            '-DBUILD_SHARED_LIBS=OFF', '-DFAAD_BUILD_CLI=OFF',
            '-DCMAKE_POSITION_INDEPENDENT_CODE=ON', '-DCMAKE_BUILD_TYPE=Release'], check=True)
        subprocess.run(['cmake', '--build', str(build_dir), '--target', 'faad', '-j2'], check=True)
        staged = work / 'prefix'
        (staged / 'include').mkdir(parents=True)
        (staged / 'lib').mkdir()
        for header in ('faad.h', 'neaacdec.h'):
            shutil.copyfile(build_dir / 'include' / header, staged / 'include' / header)
        shutil.copyfile(build_dir / 'libfaad.a', staged / 'lib/libfaad.a')
        notices = staged / 'share/doc/faad2'
        notices.mkdir(parents=True)
        for name in ('COPYING', 'AUTHORS', 'README', 'ChangeLog'):
            shutil.copyfile(source / name, notices / name)
        shutil.copyfile(source_archive, notices / f'faad2-{VERSION}.tar.gz')
        (staged / 'SOURCE_SHA256').write_text(SHA256 + '\n')
        if not check(staged):
            raise RuntimeError('Private FAAD2 build failed the channel-reporting check.')
        staged.rename(prefix)
    print(f'FAAD2: qualified private static library installed at {prefix}.')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check-only', action='store_true')
    parser.add_argument('--prefix', type=Path)
    parser.add_argument('--archive', type=Path, help='Use a local copy of the pinned source archive.')
    args = parser.parse_args()
    prefix = args.prefix.expanduser().resolve() if args.prefix else None
    if args.check_only:
        passed = check(prefix)
        print('FAAD2 channel-reporting check: ' + ('passed.' if passed else 'failed.'))
        return 0 if passed else 1
    if prefix is None:
        parser.error('--prefix is required for a private build')
    build(prefix, args.archive)
    return 0


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except (OSError, RuntimeError, subprocess.SubprocessError, tarfile.TarError) as error:
        print(f'FAAD2 setup error: {error}', file=sys.stderr)
        raise SystemExit(1)
