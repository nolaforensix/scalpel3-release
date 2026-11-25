#!/usr/bin/env python3
"""Build Scalpel3's pinned, guarded HEIC codec without replacing system codecs."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import sys
import tarfile
import tempfile
import urllib.request

REVISION = '4fb298ec1af0686211dc2def73f4f41c2ce19ce5'
SHA256 = '51f7965f23f1a8065a11c14840989e84263563e220c61930ecbd923cbfafdfe5'
URL = f'https://codeload.github.com/strukturag/libde265/tar.gz/{REVISION}'
HERE = Path(__file__).resolve().parent
PATCH = HERE / 'heic_codec.patch'
PROBE = HERE / 'heic_codec_probe.c'


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def identity():
    def compiler_version(name, default):
        command = shlex.split(os.environ.get(name, default))
        result = subprocess.run(command + ['--version'], check=True, capture_output=True,
                                text=True, timeout=30)
        return result.stdout.strip()

    return dict(source=REVISION, archive_sha256=SHA256, patch_sha256=digest(PATCH),
                setup_sha256=digest(Path(__file__)),
                probe_sha256=digest(PROBE), platform=sys.platform,
                machine=os.uname().machine,
                deployment_target=os.environ.get('MACOSX_DEPLOYMENT_TARGET', ''),
                cc=os.environ.get('CC', 'cc'), cxx=os.environ.get('CXX', 'c++'),
                cc_version=compiler_version('CC', 'cc'),
                cxx_version=compiler_version('CXX', 'c++'),
                cflags=os.environ.get('CFLAGS', ''), cxxflags=os.environ.get('CXXFLAGS', ''),
                ldflags=os.environ.get('LDFLAGS', ''))


def check(prefix):
    with tempfile.TemporaryDirectory(prefix='scalpel-heic-probe-') as temporary:
        output = Path(temporary) / 'probe'
        command = shlex.split(os.environ.get('CXX', 'c++'))
        command += ['-std=c++17', '-I' + str(prefix / 'include')]
        if sys.platform == 'darwin' and os.environ.get('MACOSX_DEPLOYMENT_TARGET'):
            command += ['-mmacosx-version-min=' + os.environ['MACOSX_DEPLOYMENT_TARGET']]
        command += ['-x', 'c++', str(PROBE), '-x', 'none',
                    str(prefix / 'lib/libscalpel_heic.a'), '-pthread', '-lm', '-o', str(output)]
        compiled = subprocess.run(command, capture_output=True, text=True)
        if compiled.returncode:
            print(compiled.stdout + compiled.stderr, end='')
            return False
        return subprocess.run([str(output)], timeout=30).returncode == 0


def build(prefix, archive):
    expected = identity()
    if prefix.exists():
        marker = prefix / 'BUILD_IDENTITY.json'
        if marker.is_file():
            recorded = json.loads(marker.read_text())
            if (recorded.get('identity') == expected
                    and (prefix / 'lib/libscalpel_heic.a').is_file()
                    and recorded.get('library_sha256') == digest(prefix / 'lib/libscalpel_heic.a')
                    and recorded.get('headers_sha256') == {
                        name: digest(prefix / 'include/libde265' / name)
                        for name in ('de265.h', 'de265-version.h', 'scalpel-guard.h')}
                    and check(prefix)):
                print(f'HEIC codec: reusing checked private library at {prefix}.')
                return
        raise RuntimeError(f'Refusing to replace existing directory {prefix}; choose a new prefix.')
    prefix.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='.heic-build-', dir=prefix.parent) as temporary:
        work = Path(temporary)
        packed = work / 'libde265.tar.gz'
        if archive:
            shutil.copyfile(archive, packed)
        else:
            print(f'HEIC codec: downloading pinned source {REVISION[:12]}.', flush=True)
            with urllib.request.urlopen(URL, timeout=60) as response, packed.open('wb') as output:
                size = 0
                while chunk := response.read(1024 * 1024):
                    size += len(chunk)
                    if size > 16 * 1024 * 1024:
                        raise RuntimeError('HEIC codec source archive exceeds its limit.')
                    output.write(chunk)
        if digest(packed) != SHA256:
            raise RuntimeError('HEIC codec source checksum mismatch; nothing installed.')
        root_name = 'libde265-' + REVISION
        with tarfile.open(packed, 'r:gz') as compressed:
            members = compressed.getmembers()
            if sum(member.size for member in members) > 64 * 1024 * 1024:
                raise RuntimeError('HEIC codec expanded source exceeds its limit.')
            for member in members:
                path = Path(member.name)
                if (path.is_absolute() or '..' in path.parts or not path.parts
                        or path.parts[0] != root_name or not (member.isfile() or member.isdir())):
                    raise RuntimeError('Unexpected HEIC codec archive entry.')
            compressed.extractall(work, members=members)
        source = work / root_name
        subprocess.run(['git', 'apply', '--check', str(PATCH)], cwd=source, check=True)
        subprocess.run(['git', 'apply', str(PATCH)], cwd=source, check=True)
        build_dir = work / 'build'
        command = ['cmake', '-S', str(source), '-B', str(build_dir),
                   '-DBUILD_SHARED_LIBS=OFF', '-DENABLE_ENCODER=OFF', '-DENABLE_DECODER=OFF',
                   '-DENABLE_SDL=OFF', '-DDE265_LOG_LEVEL=none',
                   '-DENABLE_SIMD=OFF',
                   '-DCMAKE_POSITION_INDEPENDENT_CODE=ON', '-DCMAKE_BUILD_TYPE=Release']
        if sys.platform == 'darwin':
            target = os.environ.get('MACOSX_DEPLOYMENT_TARGET')
            if not target:
                raise RuntimeError('Set MACOSX_DEPLOYMENT_TARGET consistently before a Mac build.')
            command += ['-DCMAKE_OSX_DEPLOYMENT_TARGET=' + target]
        subprocess.run(command, check=True)
        subprocess.run(['cmake', '--build', str(build_dir), '--target', 'de265', '-j2'], check=True)
        staged = work / 'prefix'
        include = staged / 'include/libde265'
        include.mkdir(parents=True)
        (staged / 'lib').mkdir()
        for name in ('de265.h', 'scalpel-guard.h'):
            shutil.copyfile(source / 'libde265' / name, include / name)
        shutil.copyfile(build_dir / 'libde265/de265-version.h', include / 'de265-version.h')
        library = staged / 'lib/libscalpel_heic.a'
        shutil.copyfile(build_dir / 'libde265/libde265.a', library)
        notices = staged / 'share/doc/scalpel-heic'
        notices.mkdir(parents=True)
        for name in ('COPYING', 'AUTHORS', 'README.md'):
            shutil.copyfile(source / name, notices / name)
        shutil.copyfile(packed, notices / f'libde265-{REVISION}.tar.gz')
        shutil.copyfile(PATCH, notices / PATCH.name)
        (staged / 'BUILD_IDENTITY.json').write_text(json.dumps(
            dict(identity=expected, library_sha256=digest(library), headers_sha256={
                name: digest(include / name)
                for name in ('de265.h', 'de265-version.h', 'scalpel-guard.h')}), indent=2) + '\n')
        if not check(staged):
            raise RuntimeError('Private HEIC library failed its guard interface checks.')
        staged.rename(prefix)
    print(f'HEIC codec: checked private static library at {prefix}.')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--prefix', type=Path)
    parser.add_argument('--archive', type=Path)
    parser.add_argument('--identity', action='store_true')
    parser.add_argument('--check-only', action='store_true')
    args = parser.parse_args()
    if args.identity:
        print(hashlib.sha256(json.dumps(identity(), sort_keys=True).encode()).hexdigest()[:20])
        return 0
    if args.prefix is None:
        parser.error('--prefix is required')
    prefix = args.prefix.expanduser().resolve()
    if args.check_only:
        return 0 if check(prefix) else 1
    build(prefix, args.archive)
    return 0


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError, tarfile.TarError) as error:
        print(f'HEIC codec setup error: {error}', file=sys.stderr)
        raise SystemExit(1)
