#!/usr/bin/env python3
"""Compile a Galaxy Watch 5 / Watch 5 Pro BakaSU Image and kernel modules."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from common import sha256, write_json
from kernel_build import check_config
from kernel_prepare import read_config
from kernel_release import configure_release_files, localversion_residual
from module_trust import verify_module_trust


def build_environment(prepare: dict, inherited: dict | None = None) -> dict:
    settings = prepare['settings']
    env = dict(inherited if inherited is not None else os.environ)
    for name in ('AVB_PRIVATE_KEY_B64', 'BUILD_NUMBER', 'KBUILD_OUTPUT', 'KCONFIG_CONFIG',
                 'LOCALVERSION', 'TARGET_PRODUCT'):
        env.pop(name, None)
    env.update({'PATH': prepare['toolchain']['root'] + '/bin:' + env['PATH'],
                'ARCH': 'arm64', 'LLVM': '1', 'LLVM_IAS': '1',
                'CROSS_COMPILE': 'aarch64-linux-gnu-', 'CROSS_COMPILE_COMPAT': 'arm-linux-gnueabi-',
                'KBUILD_BUILD_USER': 'build-user', 'KBUILD_BUILD_HOST': 'build-host',
                'KBUILD_BUILD_VERSION': '1', 'KBUILD_BUILD_TIMESTAMP': 'Thu Jan  1 00:00:00 UTC 1970',
                'SOURCE_DATE_EPOCH': '0', 'KCONFIG_NOTIMESTAMP': '1',
                'BRANCH': settings['branch'], 'KMI_GENERATION': settings['kmi_generation'],
                'TARGET_SOC': settings['target_soc'],
                'TARGET_BUILD_VARIANT': settings['target_build_variant'],
                'PLATFORM_VERSION': settings['platform_version'],
                'KCFLAGS': '-D__ANDROID_COMMON_KERNEL__',
                'LOCALVERSION': settings['release_suffix']})
    env['GIT_CEILING_DIRECTORIES'] = str(Path(prepare['settings']['source']).resolve().parents[1])
    return env


def check_stock_protection(stock: Path, built: Path, target_soc: str) -> dict:
    before, after = read_config(stock), read_config(built)
    names = ['CONFIG_COMPAT', 'CONFIG_CFI_CLANG', 'CONFIG_CFI_CLANG_SHADOW',
             'CONFIG_LTO_CLANG', 'CONFIG_LTO_CLANG_THIN', 'CONFIG_MODVERSIONS',
             'CONFIG_MODULE_SIG', 'CONFIG_MODULE_SIG_FORCE', 'CONFIG_MODULE_SIG_PROTECT',
             'CONFIG_TRIM_UNUSED_KSYMS', 'CONFIG_SOC_' + target_soc.upper()]
    preserved = {name: {'stock': before.get(name, 'n'), 'build': after.get(name, 'n'),
                        'same': before.get(name, 'n') == after.get(name, 'n')}
                 for name in names}
    return {'settings': preserved, 'passed': all(row['same'] for row in preserved.values())}


def module_protection_report(output: Path, config: dict[str, str], destination: Path) -> dict:
    names = ('gki_module_protected_exports.h', 'gki_module_unprotected.h')
    generated = output / 'include/generated'
    rows, symbol_sets = {}, {}
    for name in names:
        path = generated / name
        if not path.is_file():
            rows[name] = {'present': False, 'reason': 'This Watch5 source does not generate this optional header'}
            continue
        symbols = sorted(set(re.findall(r'"([A-Za-z0-9_]+)"', path.read_text())))
        symbol_sets[name] = symbols
        rows[name] = {'sha256': sha256(path), 'symbol_count': len(symbols)}
    report = {'module_sig_protect': config.get('CONFIG_MODULE_SIG_PROTECT', 'n'),
              'generated_headers': rows, 'symbols': symbol_sets,
              'scope': 'Kernel-generated module signature/protected export policy; original signing keys are checked separately.'}
    write_json(destination, report)
    return report


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--work', type=Path, required=True)
    parser.add_argument('--jobs', type=int, default=max(1, os.cpu_count() or 2))
    args = parser.parse_args()
    work = args.work.resolve()
    prepare = json.loads((work / 'prepare.json').read_text())
    settings = prepare['settings']
    source, output = Path(settings['source']), work / 'out'
    if not source.resolve().is_relative_to((work / 'src').resolve()):
        raise ValueError('GW5 kernel source is outside the build workspace')
    env = build_environment(prepare)
    command = ['make', '-C', str(source), f'O={output}', 'ARCH=arm64', 'LLVM=1', 'LLVM_IAS=1']
    release = None
    release_detection = None
    probe_result = None
    attempts = [False] + ([True] if settings.get('release_prepend') else [])
    for include_prepend in attempts:
        configure_release_files(source, output, settings, include_prepend=include_prepend)
        env['LOCALVERSION'] = ''
        subprocess.run([*command, 'olddefconfig'], env=env, check=True)
        config_report = check_config(work / 'stock/stock.config', output / '.config', prepare['config_overrides'])
        protection = check_stock_protection(work / 'stock/stock.config', output / '.config', settings['target_soc'])
        config_report['stock_driver_and_security_settings_preserved'] = protection['settings']
        config_report['passed'] = config_report['passed'] and protection['passed']
        write_json(work / 'config-check.json', config_report)
        if not config_report['passed']:
            raise ValueError('Required BakaSU, stock ABI, CFI or module protection settings changed; see config-check.json')
        if config_report['other_changes']:
            print('Additional Watch5 Kconfig changes are recorded in config-check.json:',
                  ', '.join(config_report['other_changes']), flush=True)
        subprocess.run([*command, 'prepare'], env=env, check=True)
        probe = subprocess.check_output([*command, '--no-print-directory', '-s', 'kernelrelease'],
                                        env=env, text=True).strip().splitlines()[-1]
        try:
            residual = localversion_residual(settings['kernel_source_version'], settings['kernel_release'], probe)
        except ValueError:
            probe_result = probe
            continue
        env['LOCALVERSION'] = residual
        subprocess.run([*command, 'prepare'], env=env, check=True)
        release = subprocess.check_output([*command, '--no-print-directory', '-s', 'kernelrelease'],
                                          env=env, text=True).strip().splitlines()[-1]
        if release == settings['kernel_release']:
            release_detection = {'probe': probe, 'include_prepend': include_prepend,
                                 'localversion': residual}
            break
        probe_result = release
    if release != settings['kernel_release']:
        raise ValueError(f'Built kernel release differs from original: expected={settings["kernel_release"]!r}, '
                         f'observed={probe_result or release!r}')
    subprocess.run([*command, f'-j{max(1, args.jobs)}', 'Image', 'modules'], env=env, check=True)
    image = output / 'arch/arm64/boot/Image'
    symvers = output / 'Module.symvers'
    system_map = output / 'System.map'
    if not image.is_file() or image.read_bytes()[56:60] != b'ARMd':
        raise ValueError('Build did not produce an uncompressed ARM64 Image')
    if not symvers.is_file() or not symvers.stat().st_size:
        raise ValueError('Build did not produce a populated Module.symvers')
    if 'ksu_' not in system_map.read_text():
        raise ValueError('Built kernel has no BakaSU symbols')
    config = read_config(output / '.config')
    module_protection_report(output, config, work / 'module-protection.json')
    trust = verify_module_trust(output / 'vmlinux', image, work / 'stock/stock-module-keys.pem',
                                work / 'module-trust.json')
    report = {'device_family': 'galaxy-watch5', 'kernel_release': release,
              'image_sha256': sha256(image), 'image_bytes': image.stat().st_size,
              'module_symvers_sha256': sha256(symvers), 'module_symvers_entries': len(symvers.read_text().splitlines()),
              'bakasu': prepare['bakasu'], 'has_bakasu_symbols': True,
              'original_module_trust_verified': trust['passed'], 'release_detection': release_detection,
              'external_vendor_module_abi_checked': False, 'full_targets': ['Image', 'modules']}
    write_json(work / 'compile.json', report)
    print(f'Compiled GW5 Image and modules: {sha256(image)}; Module.symvers: {sha256(symvers)}', flush=True)


if __name__ == '__main__':
    main()
