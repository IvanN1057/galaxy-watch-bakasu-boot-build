#!/usr/bin/env python3
"""Prepare a Galaxy Watch 5 / Watch 5 Pro Samsung kernel tree for BakaSU."""
from __future__ import annotations

import argparse
import json
import os
import re
import struct
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from common import write_json
from kernel_prepare import (add_hooks, install_bakasu, prepare_config, prepare_toolchain,
                            read_assignments, read_config)
from kernel_release import release_settings


def source_soc(source: Path, stock_config: dict[str, str]) -> tuple[str, list[str]]:
    """Resolve SoC from the recovered config and root-level Samsung build files."""
    config_socs = sorted({match.group(1) for key, value in stock_config.items()
                          if key.startswith('CONFIG_SOC_') and value == 'y'
                          and (match := re.fullmatch(r'CONFIG_SOC_(S5E[0-9A-F]+)', key))})
    build_socs = set()
    for path in sorted(source.glob('build.config.erd5515_*')):
        values = read_assignments(path)
        value = values.get('TARGET_SOC', '')
        if re.fullmatch(r'[A-Za-z0-9_]+', value):
            build_socs.add(value)
    if len(config_socs) == 1:
        soc = config_socs[0].lower()
    elif len(build_socs) == 1:
        soc = next(iter(build_socs))
    else:
        raise ValueError(f'Cannot determine one Watch5 SoC (config={config_socs}, build.config={sorted(build_socs)})')
    if build_socs and build_socs != {soc}:
        raise ValueError(f'Watch5 config/build.config SoC mismatch: config={soc}, build.config={sorted(build_socs)}')
    return soc, sorted(source.glob('build.config.erd5515_*'))


def default_toolchain_url(settings: dict[str, str]) -> str:
    """Use the AOSP kernel-build branch when android13-release lacks r450784e."""
    branch = settings['branch']
    clang = settings['clang_version']
    archive_branch = ('master-kernel-build-2022'
                      if branch == 'android13-5.15' and clang == 'r450784e'
                      else f'{branch.split("-", 1)[0]}-release')
    return ('https://android.googlesource.com/platform/prebuilts/clang/host/linux-x86/'
            f'+archive/refs/heads/{archive_branch}/clang-{clang}.tar.gz')


def build_settings(source: Path, stock: dict, stock_config: Path, source_manifest: Path) -> dict:
    constants = read_assignments(source / 'build.config.constants')
    makefile = read_assignments(source / 'Makefile')
    version = '.'.join(makefile[key] for key in ('VERSION', 'PATCHLEVEL', 'SUBLEVEL')) + makefile.get('EXTRAVERSION', '')
    config = read_config(stock_config)
    release = stock['kernel_release']
    version_settings = release_settings(source, version, release, config)
    soc, config_files = source_soc(source, config)
    manifest = json.loads(source_manifest.read_text())
    fragments = [row['path'] for package in manifest['packages']
                 for row in package['merge']['kernel']['overwritten_files']
                 if row['path'].startswith('arch/arm64/configs/')]
    generation = re.search(r'-android\d+-(\d+)', release)
    return {**version_settings, 'device_family': 'galaxy-watch5', 'source': str(source),
            'branch': constants.get('BRANCH', ''), 'clang_version': constants.get('CLANG_VERSION', ''),
            'kmi_generation': generation.group(1) if generation else '', 'target_soc': soc,
            'target_build_variant': 'user',
            'platform_version': constants.get('PLATFORM_VERSION', ''),
            'source_build_configs': [path.name for path in config_files],
            'model_config_fragments_from_overlays': fragments,
            'abi_whitelist_source': 'gki/abi_symbollist.raw'}


def platform_version_from_boot(boot: Path) -> str:
    with boot.open('rb') as stream:
        header = stream.read(48)
    if len(header) != 48 or header[:8] != b'ANDROID!':
        raise ValueError('Cannot read Android OS version from original boot header')
    version = struct.unpack_from('<I', header, 40)[0]
    os_version = struct.unpack_from('<I', header, 44 if version == 2 else 16)[0]
    major = (os_version >> 25) & 0x7f
    if not major:
        raise ValueError('Original boot header does not contain an Android platform version')
    return str(major)


def prepare_watch5_config(source: Path, stock_dir: Path, output: Path) -> dict:
    overrides = prepare_config(source, stock_dir, output)
    whitelist = (source / 'gki/abi_symbollist.raw').resolve()
    if not whitelist.is_file() or not whitelist.stat().st_size:
        raise ValueError(f'Watch5 ABI whitelist is missing or empty: {whitelist}')
    subprocess.run(['bash', str(source / 'scripts/config'), '--file', str(output / '.config'),
                    '--set-str', 'UNUSED_KSYMS_WHITELIST', str(whitelist)], check=True)
    overrides['UNUSED_KSYMS_WHITELIST'] = str(whitelist)
    return overrides


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', type=Path, required=True)
    parser.add_argument('--work', type=Path, required=True)
    parser.add_argument('--stock-dir', type=Path, required=True)
    parser.add_argument('--source-manifest', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--repository', default=os.environ.get('BAKASU_REPOSITORY', ''))
    parser.add_argument('--ref', default=os.environ.get('BAKASU_REF', ''))
    parser.add_argument('--toolchain-url', default=os.environ.get('TOOLCHAIN_URL', ''))
    args = parser.parse_args()
    stock = json.loads((args.stock_dir / 'stock-boot.json').read_text())
    settings = build_settings(args.source, stock, args.stock_dir / 'stock.config', args.source_manifest)
    settings['platform_version'] = settings['platform_version'] or platform_version_from_boot(
        args.stock_dir / 'stock-boot.img')
    bakasu = install_bakasu(args.source, args.repository, args.ref)
    write_json(args.work / 'bakasu.json', bakasu)
    add_hooks(args.source)
    overrides = prepare_watch5_config(args.source, args.stock_dir, args.output)
    toolchain_url = args.toolchain_url or default_toolchain_url(settings)
    toolchain = prepare_toolchain(args.source, args.work, settings, toolchain_url)
    if not re.search(r'\bbased on ' + re.escape(settings['clang_version']) + r'\b',
                     toolchain['version_output']):
        raise ValueError('Downloaded Clang revision does not match build.config.constants: '
                         f'expected {settings["clang_version"]!r}')
    manifest = {'settings': settings, 'bakasu': bakasu, 'toolchain': toolchain,
                'config_overrides': overrides, 'toolchain_url_resolution': toolchain_url}
    write_json(args.work / 'prepare.json', manifest)
    if os.environ.get('GITHUB_OUTPUT'):
        with open(os.environ['GITHUB_OUTPUT'], 'a') as stream:
            stream.write(f'bakasu_commit={bakasu["commit"]}\n')
    print(f'Prepared GW5 {settings["kernel_release"]}; SoC {settings["target_soc"]}; '
          f'clang {settings["clang_version"]}', flush=True)


if __name__ == '__main__':
    main()
