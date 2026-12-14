#!/usr/bin/env python3
"""Read a Samsung boot template, recover build inputs, and package only boot.img."""
from __future__ import annotations

import argparse
import base64
import gzip
import hashlib
import os
import re
import shutil
import struct
import subprocess
import tempfile
import zlib
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa

from common import download, sha256, write_json


def normalize_boot(data: bytes) -> bytes:
    if data.startswith(b'ANDROID!'):
        return data
    if data.startswith(b'\x1f\x8b'):
        return normalize_boot(gzip.decompress(data))
    if data.startswith(b'\x04\x22\x4d\x18'):
        import lz4.frame
        return normalize_boot(lz4.frame.decompress(data))
    raise ValueError('The boot link must download an Android boot image (.img, .img.gz or .img.lz4)')


def layout(data: bytes) -> dict:
    if len(data) < 4096 or data[:8] != b'ANDROID!':
        raise ValueError('Missing Android boot image header')
    version = struct.unpack_from('<I', data, 40)[0]
    if version == 2:
        page_size = struct.unpack_from('<I', data, 36)[0]
        header_size = struct.unpack_from('<I', data, 1644)[0]
        if page_size < 2048 or page_size & (page_size - 1) or header_size < 1660:
            raise ValueError('Invalid Android boot header v2 page or header size')
        kernel_size, ramdisk_size, second_size = struct.unpack_from('<III', data, 8)[0], struct.unpack_from('<I', data, 16)[0], struct.unpack_from('<I', data, 24)[0]
        kernel_offset = page_size
        ramdisk_offset = kernel_offset + ((kernel_size + page_size - 1) // page_size) * page_size
        second_offset = ramdisk_offset + ((ramdisk_size + page_size - 1) // page_size) * page_size
        recovery_dtbo_size = struct.unpack_from('<I', data, 1632)[0]
        recovery_dtbo_offset = struct.unpack_from('<Q', data, 1636)[0]
        dtb_size = struct.unpack_from('<I', data, 1648)[0]
        dtbo_end = (recovery_dtbo_offset + recovery_dtbo_size) if recovery_dtbo_size else second_offset
        dtb_offset = ((dtbo_end + page_size - 1) // page_size) * page_size
        result = {'header_version': version, 'header_size': header_size, 'page_size': page_size,
                  'kernel_size': kernel_size, 'ramdisk_size': ramdisk_size, 'second_size': second_size,
                  'kernel_offset': kernel_offset, 'kernel_end': kernel_offset + kernel_size,
                  'kernel_padded_end': ramdisk_offset, 'ramdisk_offset': ramdisk_offset,
                  'second_offset': second_offset, 'recovery_dtbo_size': recovery_dtbo_size,
                  'recovery_dtbo_offset': recovery_dtbo_offset, 'dtb_size': dtb_size,
                  'dtb_offset': dtb_offset,
                  'file_size_4k_aligned': len(data) % 4096 == 0,
                  'gki_signature_size': 0, 'partition_size': len(data),
                  'original_image_size': len(data), 'has_avb_footer': False}
    elif version in (3, 4):
        kernel_size, ramdisk_size, _, header_size = struct.unpack_from('<4I', data, 8)
        result = {'header_version': version, 'header_size': header_size, 'page_size': 4096,
                  'kernel_size': kernel_size, 'ramdisk_size': ramdisk_size,
                  'kernel_offset': 4096, 'kernel_end': 4096 + kernel_size,
                  'kernel_padded_end': 4096 + ((kernel_size + 4095) // 4096) * 4096,
                  'file_size_4k_aligned': len(data) % 4096 == 0,
                  'gki_signature_size': struct.unpack_from('<I', data, 1580)[0] if version == 4 else 0,
                  'partition_size': len(data), 'original_image_size': len(data), 'has_avb_footer': False}
    else:
        raise ValueError(f'Cannot parse boot header v{version} using the supported Android boot image layout')
    if data[-64:-60] == b'AVBf':
        footer = struct.unpack_from('>4s2I3Q28s', data, len(data) - 64)
        result.update(original_image_size=footer[3], vbmeta_offset=footer[4],
                      vbmeta_size=footer[5], has_avb_footer=True)
        if not (0 < footer[3] <= footer[4] and footer[4] + footer[5] <= len(data) - 64):
            raise ValueError('Invalid original boot AVB footer bounds')
        if footer[4] % 4096:
            raise ValueError('Original boot AVB metadata offset is not 4 KiB aligned')
    kernel_size = result['kernel_size']
    if not (0 < kernel_size <= result['original_image_size'] - result['kernel_offset']):
        raise ValueError('Kernel payload extends beyond the original boot image')
    if version == 2:
        if result['kernel_padded_end'] > result['original_image_size']:
            raise ValueError('Kernel padding extends beyond the original boot image')
        if result['recovery_dtbo_size'] and not (result['kernel_padded_end'] <= result['recovery_dtbo_offset'] < result['original_image_size']):
            raise ValueError('Recovery DTBO offset is outside the original boot image')
        if result['dtb_size'] and result['dtb_offset'] + result['dtb_size'] > result['original_image_size']:
            raise ValueError('DTB extends beyond the original boot image')
    elif not (1580 <= header_size <= 4096):
        raise ValueError('Invalid Android boot header size')
    return result


def decode_kernel_payload(kernel: bytes) -> tuple[bytes, str]:
    if kernel.startswith(b'\x1f\x8b'):
        return gzip.decompress(kernel), 'gzip'
    if kernel.startswith(b'ANDROID!') or kernel[56:60] == b'ARMd':
        return kernel, 'none'
    raise ValueError('Unsupported compressed kernel payload; expected gzip or an uncompressed ARM64 Image')


def encode_kernel_payload(kernel: bytes, compression: str) -> bytes:
    return gzip.compress(kernel, compresslevel=9, mtime=0) if compression == 'gzip' else kernel


def extract_config(kernel: bytes) -> bytes:
    start = kernel.find(b'IKCFG_ST\x1f\x8b')
    if start < 0:
        raise ValueError('Original boot kernel does not contain IKCONFIG; provide an original boot with embedded configuration')
    decoder = zlib.decompressobj(wbits=31)
    data = decoder.decompress(kernel[start + 8:])
    if not decoder.eof or not decoder.unused_data.startswith(b'IKCFG_ED') or b'CONFIG_' not in data:
        raise ValueError('Original kernel IKCONFIG is incomplete')
    return data


def kernel_release(kernel: bytes) -> str:
    match = re.search(rb'Linux version ([A-Za-z0-9_.+\-]+)', kernel)
    if match and match.group(1) != b'%s':
        return match.group(1).decode('ascii')
    supplied = os.environ.get('KERNEL_RELEASE', '').strip()
    if re.fullmatch(r'[A-Za-z0-9_.+\-]+', supplied):
        return supplied
    raise ValueError('Original kernel uses a runtime release placeholder; provide KERNEL_RELEASE from the watch uname -r')


def is_self_signed(certificate) -> bool:
    if certificate.subject != certificate.issuer:
        return False
    key = certificate.public_key()
    try:
        if isinstance(key, rsa.RSAPublicKey):
            key.verify(certificate.signature, certificate.tbs_certificate_bytes,
                       padding.PKCS1v15(), certificate.signature_hash_algorithm)
        elif isinstance(key, ec.EllipticCurvePublicKey):
            key.verify(certificate.signature, certificate.tbs_certificate_bytes,
                       ec.ECDSA(certificate.signature_hash_algorithm))
        else:
            return False
    except Exception:
        return False
    return True


def module_certificates(kernel: bytes) -> tuple[bytes, list[dict]]:
    """Recover embedded self-signed kernel keys; exclude separately issued FIVE certs."""
    offset, pem, report, seen = 0, bytearray(), [], set()
    while True:
        offset = kernel.find(b'\x30\x82', offset)
        if offset < 0:
            break
        size = int.from_bytes(kernel[offset + 2:offset + 4], 'big') + 4
        der = kernel[offset:offset + size]
        try:
            cert = x509.load_der_x509_certificate(der)
        except ValueError:
            offset += 1
            continue
        fingerprint = cert.fingerprint(hashes.SHA256()).hex()
        selected = is_self_signed(cert)
        report.append({'offset': offset, 'sha256_der': fingerprint,
                       'subject': cert.subject.rfc4514_string(), 'selected_self_signed_key': selected})
        if selected and fingerprint not in seen:
            seen.add(fingerprint)
            pem.extend(cert.public_bytes(serialization.Encoding.PEM))
        offset += size
    return bytes(pem), report


def inspect_boot(boot: Path, work: Path, *, url: str | None = None) -> dict:
    work.mkdir(parents=True, exist_ok=True)
    identity = download(url, work / 'boot-download.bin') if url else {'file': boot.name, 'sha256': sha256(boot)}
    raw = (work / 'boot-download.bin').read_bytes() if url else boot.read_bytes()
    data = normalize_boot(raw)
    info = layout(data)
    kernel_payload = data[info['kernel_offset']:info['kernel_end']]
    kernel, compression = decode_kernel_payload(kernel_payload)
    info['kernel_compression'] = compression
    if kernel[56:60] != b'ARMd':
        raise ValueError('Cannot read an uncompressed ARM64 Image from the original boot')
    config = extract_config(kernel)
    certificates, cert_report = module_certificates(kernel)
    if not certificates and any(value in config for value in
                                (b'CONFIG_MODULE_SIG_PROTECT=y', b'CONFIG_MODULE_SIG_FORCE=y')):
        raise ValueError('Original kernel requires trusted modules, but no self-signed module key could be recovered')
    (work / 'stock-boot.img').write_bytes(data)
    (work / 'stock-Image').write_bytes(kernel)
    (work / 'stock.config').write_bytes(config)
    (work / 'stock-module-keys.pem').write_bytes(certificates)
    info.update({'download': identity, 'sha256': hashlib.sha256(data).hexdigest(),
                 'kernel_sha256': hashlib.sha256(kernel).hexdigest(),
                 'kernel_release': kernel_release(kernel), 'certificates': cert_report})
    write_json(work / 'stock-boot.json', info)
    print(f'Original kernel: {info["kernel_release"]}; boot SHA-256: {info["sha256"]}')
    print(f'Recovered {sum(c["selected_self_signed_key"] for c in cert_report)} self-signed kernel module key(s)')
    return info


def replace_kernel(template: bytes, kernel: bytes) -> tuple[bytes, dict]:
    info = layout(template)
    if info['header_version'] == 2:
        if not info['file_size_4k_aligned']:
            raise ValueError('Original boot file length is not 4 KiB aligned; supply the complete original boot image')
        if kernel[56:60] != b'ARMd':
            raise ValueError('Compiled payload is not an ARM64 Image')
        old_payload = template[info['kernel_offset']:info['kernel_end']]
        _, compression = decode_kernel_payload(old_payload)
        replacement = encode_kernel_payload(kernel, compression)
        page = info['page_size']
        old_padded_size = ((info['kernel_size'] + page - 1) // page) * page
        new_padded_size = ((len(replacement) + page - 1) // page) * page
        old_end = info['kernel_offset'] + old_padded_size
        tail = template[old_end:info['original_image_size']]
        marker = template.find(b'SEANDROIDENFORCE', old_end, info['original_image_size'])
        marker_pad = 0
        if marker >= 0 and (marker + new_padded_size - old_padded_size) % 4096 != marker % 4096:
            marker_pad = page
            marker_index = marker - old_end
            tail = tail[:marker_index] + bytes(marker_pad) + tail[marker_index:]
        padding = bytes(new_padded_size - len(replacement))
        output = bytearray(template[:info['kernel_offset']] + replacement + padding + tail)
        if len(output) > info['partition_size'] - 68 * 1024:
            raise ValueError('Rebuilt v2 boot payload leaves too little room for AVB metadata in the original partition')
        struct.pack_into('<I', output, 8, len(replacement))
        delta = new_padded_size - old_padded_size
        if info['recovery_dtbo_size']:
            struct.pack_into('<Q', output, 1636, info['recovery_dtbo_offset'] + delta)
        new_info = layout(bytes(output))
        if new_info['header_version'] == 2:
            digest = hashlib.sha1()
            sections = [output[new_info['kernel_offset']:new_info['kernel_end']],
                        output[new_info['ramdisk_offset']:new_info['ramdisk_offset'] + new_info['ramdisk_size']],
                        output[new_info['second_offset']:new_info['second_offset'] + new_info['second_size']],
                        output[new_info['recovery_dtbo_offset']:new_info['recovery_dtbo_offset'] + new_info['recovery_dtbo_size']]
                        if new_info['recovery_dtbo_size'] else b'',
                        output[new_info['dtb_offset']:new_info['dtb_offset'] + new_info['dtb_size']]
                        if new_info['dtb_size'] else b'']
            for section in sections:
                digest.update(section)
                digest.update(struct.pack('<I', len(section)))
            output[576:608] = digest.digest() + bytes(12)
        info.update({'kernel_compression': compression, 'new_kernel_size': len(replacement),
                     'new_kernel_uncompressed_size': len(kernel),
                     'new_kernel_offset': info['kernel_offset'],
                     'new_kernel_end': info['kernel_offset'] + len(replacement),
                     'unsigned_image_size': len(output), 'tail_size': len(tail),
                     'tail_sha256': hashlib.sha256(tail).hexdigest(),
                     'kernel_page_delta': delta,
                     'seandroid_marker_original_offset': marker,
                     'seandroid_marker_alignment_padding': marker_pad,
                     'seandroid_marker_new_offset': marker + delta + marker_pad if marker >= 0 else -1,
                     'recovery_dtbo_offset_after': info['recovery_dtbo_offset'] + delta
                     if info['recovery_dtbo_size'] else 0})
        return bytes(output), info
    if not info['file_size_4k_aligned']:
        raise ValueError('Original boot file length is not 4 KiB aligned; supply the complete original boot image')
    if kernel[56:60] != b'ARMd':
        raise ValueError('Compiled payload is not an ARM64 Image')
    # A pre-existing v4 GKI signature authenticates the old Image; preserving it
    # would misrepresent the new payload. Templates used by this packer have this field zero.
    if info['gki_signature_size']:
        raise ValueError('Template contains a separate GKI boot signature that must be rebuilt before kernel replacement')
    old_end = 4096 + info['kernel_size']
    tail = template[old_end:info['original_image_size']]
    if (len(kernel) - info['kernel_size']) % 4096:
        raise ValueError('New Image changes the template page alignment; cannot preserve its tail correctly')
    output = bytearray(template[:4096]) + kernel + tail
    if len(output) > info['partition_size']:
        raise ValueError('Replaced boot payload exceeds the original boot partition size')
    struct.pack_into('<I', output, 8, len(kernel))
    marker = output.find(b'SEANDROIDENFORCE', 4096 + len(kernel))
    old_marker = template.find(b'SEANDROIDENFORCE', old_end, info['original_image_size'])
    if old_marker >= 0 and marker % 4096 != old_marker % 4096:
        raise ValueError('Samsung tail alignment changed')
    info.update({'new_kernel_size': len(kernel), 'new_kernel_offset': 4096,
                 'new_kernel_end': 4096 + len(kernel), 'unsigned_image_size': len(output),
                 'tail_size': len(tail), 'tail_sha256': hashlib.sha256(tail).hexdigest(),
                 'original_seandroid_marker_offset': old_marker,
                 'seandroid_marker_offset': marker,
                 'seandroid_4k_alignment_preserved': marker < 0 or marker % 4096 == old_marker % 4096})
    return bytes(output), info


def decode_signing_key(value: str, target: Path) -> None:
    if not value.strip():
        raise ValueError('Signed build requires the AVB_PRIVATE_KEY_B64 repository secret')
    try:
        raw = base64.b64decode(''.join(value.split()), validate=True)
        key = serialization.load_pem_private_key(raw, password=None)
    except (ValueError, TypeError):
        raise ValueError('AVB_PRIVATE_KEY_B64 must contain base64 of an unencrypted PEM RSA private key') from None
    if not isinstance(key, rsa.RSAPrivateKey) or key.key_size != 4096:
        raise ValueError('Use a 4096-bit RSA key for SHA256_RSA4096 boot signing')
    target.write_bytes(raw)
    target.chmod(0o600)


def verify_preserved_module_certificates(stock_kernel: bytes, new_kernel: bytes) -> dict:
    """Check certificate bytes in the final payload independently of AVB signing."""
    bundle, _ = module_certificates(stock_kernel)
    expected = x509.load_pem_x509_certificates(bundle) if bundle else []
    fingerprints, missing = [], []
    for cert in expected:
        fingerprint = cert.fingerprint(hashes.SHA256()).hex()
        fingerprints.append(fingerprint)
        if cert.public_bytes(serialization.Encoding.DER) not in new_kernel:
            missing.append(fingerprint)
    if missing:
        raise ValueError('Original module signing certificate missing from final boot kernel: ' + ', '.join(missing))
    return {'original_module_certificate_sha256': fingerprints, 'all_preserved': True}


def verify_packaged(output: Path, stock: Path, image: Path, *, signed: bool) -> dict:
    data = output.read_bytes()
    stock_data = stock.read_bytes()
    compiled = image.read_bytes()
    stock_layout = layout(stock_data)
    if stock_layout['header_version'] == 2:
        expected, expected_info = replace_kernel(stock_data, compiled)
        if len(data) != stock_layout['partition_size'] or data[:len(expected)] != expected:
            raise ValueError('Final v2 boot header, compressed kernel, ramdisk, DTB or preserved tail differs from inputs')
        if signed:
            final = layout(data)
            if not final['has_avb_footer'] or final['original_image_size'] != len(expected):
                raise ValueError('Signed v2 boot AVB footer does not cover the rebuilt boot payload')
        elif any(data[len(expected):]):
            raise ValueError('Unsigned v2 output must contain only zero padding after the rebuilt boot payload')
        if expected_info['seandroid_marker_new_offset'] >= 0 and expected_info['seandroid_marker_new_offset'] % 4096:
            raise ValueError('Samsung SEANDROIDENFORCE marker lost its 4 KiB alignment')
        original_payload = stock_data[stock_layout['kernel_offset']:stock_layout['kernel_end']]
        final_layout = layout(data)
        final_payload = data[final_layout['kernel_offset']:final_layout['kernel_end']]
        original_kernel, _ = decode_kernel_payload(original_payload)
        final_kernel, _ = decode_kernel_payload(final_payload)
        certificates = verify_preserved_module_certificates(original_kernel, final_kernel)
        return {'header_verified': True, 'kernel_payload_verified': True,
                'samsung_tail_verified': True, 'module_certificates': certificates,
                'kernel_offset': stock_layout['kernel_offset'],
                'kernel_compression': expected_info['kernel_compression'],
                'file_size_4k_aligned': len(data) % 4096 == 0,
                'same_size_as_original_boot': len(data) == len(stock_data),
                'payload_end': len(expected),
                'unsigned_zero_padding_bytes': None if signed else len(data) - len(expected),
                'avb_footer_present': data[-64:-60] == b'AVBf',
                'signed': signed, 'sha256': sha256(output), 'bytes': len(data),
                'layout': final_layout}
    # Parse and compare the actual output slices independently of replace_kernel:
    # a bug that appended a full old boot must not validate itself here.
    info = layout(stock_data)
    header = bytearray(stock_data[:4096])
    struct.pack_into('<I', header, 8, len(compiled))
    new_end = 4096 + len(compiled)
    tail = stock_data[4096 + info['kernel_size']:info['original_image_size']]
    payload_end = new_end + len(tail)
    if (data[:4096] != header or data[4096:new_end] != compiled
            or data[new_end:payload_end] != tail):
        raise ValueError('Final boot header, compiled kernel or Samsung tail does not match the inputs')
    old_marker = stock_data.find(b'SEANDROIDENFORCE', info['kernel_end'], info['original_image_size'])
    marker = data.find(b'SEANDROIDENFORCE', new_end, payload_end)
    if old_marker >= 0 and (marker != new_end + old_marker - info['kernel_end']
                            or marker % 4096 != old_marker % 4096):
        raise ValueError('Final boot Samsung marker offset or alignment is incorrect')
    info.update({'new_kernel_size': len(compiled), 'new_kernel_offset': 4096,
                 'new_kernel_end': new_end, 'unsigned_image_size': payload_end,
                 'tail_size': len(tail), 'tail_sha256': hashlib.sha256(tail).hexdigest(),
                 'original_seandroid_marker_offset': old_marker, 'seandroid_marker_offset': marker,
                 'seandroid_4k_alignment_preserved': marker < 0 or marker % 4096 == old_marker % 4096})
    if len(data) != info['partition_size'] or len(data) % 4096:
        raise ValueError('Final boot file size must match the original boot and be 4 KiB aligned')
    if signed:
        final = layout(data)
        if len(data) != info['partition_size'] or not final['has_avb_footer']:
            raise ValueError('Signed boot partition size or AVB footer is incorrect')
        if final['original_image_size'] != payload_end:
            raise ValueError('Signed boot AVB original_image_size is incorrect')
    elif any(data[payload_end:]):
        raise ValueError('Unsigned output may contain only zero padding after the preserved Samsung tail; no old AVB metadata')
    certificates = verify_preserved_module_certificates(
        stock_data[4096:4096 + info['kernel_size']], data[4096:4096 + info['new_kernel_size']])
    return {'header_verified': True, 'kernel_payload_verified': True, 'samsung_tail_verified': True,
            'module_certificates': certificates, 'kernel_offset': 4096,
            'file_size_4k_aligned': len(data) % 4096 == 0,
            'same_size_as_original_boot': len(data) == len(stock_data),
            'payload_end': payload_end,
            'unsigned_zero_padding_bytes': None if signed else len(data) - payload_end,
            'avb_footer_present': data[-64:-60] == b'AVBf',
            'signed': signed, 'sha256': sha256(output), 'bytes': len(data), 'layout': info}


def package_boot(stock: Path, image: Path, output: Path, manifest: Path,
                 *, unsigned: bool, key_b64: str = '', salt: str | None = None) -> dict:
    rebuilt, info = replace_kernel(stock.read_bytes(), image.read_bytes())
    if output.exists():
        raise ValueError('boot output already exists; use a new output path')
    output.parent.mkdir(parents=True, exist_ok=True)
    avbtool = Path(__file__).with_name('avbtool.py')
    # Keep key material outside source/build/dist trees and expose it only after
    # compilation. Neither source Makefiles nor uploaded artifacts receive it.
    with tempfile.TemporaryDirectory(prefix='gw-boot-sign-') as temp_name:
        temp = Path(temp_name)
        candidate = temp / 'boot.img'
        candidate.write_bytes(rebuilt)
        key = temp / 'avb-key.pem'
        if not unsigned:
            decode_signing_key(key_b64, key)
            selected_salt = salt or sha256(image)
            if not re.fullmatch(r'[0-9a-fA-F]+', selected_salt) or len(selected_salt) % 2:
                raise ValueError('AVB salt must be an even-length hexadecimal string')
            subprocess.run(['python3', str(avbtool), 'add_hash_footer', '--image', str(candidate),
                            '--partition_size', str(info['partition_size']), '--partition_name', 'boot',
                            '--algorithm', 'SHA256_RSA4096', '--key', str(key), '--salt', selected_salt], check=True)
            subprocess.run(['python3', str(avbtool), 'verify_image', '--image', str(candidate),
                            '--key', str(key)], check=True)
        else:
            # Keep the original partition length and 4 KiB file alignment,
            # without copying the old AVB block/footer or creating a new one.
            with candidate.open('ab') as stream:
                stream.write(bytes(info['partition_size'] - len(rebuilt)))
        verified = verify_packaged(candidate, stock, image, signed=not unsigned)
        shutil.copyfile(candidate, output)
    report = {'output': output.name, 'stock_boot_sha256': sha256(stock), 'kernel_sha256': sha256(image),
              'avb_algorithm': None if unsigned else 'SHA256_RSA4096',
              'avb_salt': None if unsigned else selected_salt, 'verification': verified}
    write_json(manifest, report)
    print(f'Created {output.name}: {verified["bytes"]} bytes; SHA-256: {verified["sha256"]}')
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='command', required=True)
    inspect = sub.add_parser('inspect')
    inspect.add_argument('--url')
    inspect.add_argument('--boot', type=Path)
    inspect.add_argument('--work', type=Path, required=True)
    pack = sub.add_parser('pack')
    pack.add_argument('--stock', type=Path, required=True)
    pack.add_argument('--kernel', type=Path, required=True)
    pack.add_argument('--output', type=Path, required=True)
    pack.add_argument('--manifest', type=Path, required=True)
    pack.add_argument('--unsigned', action='store_true')
    pack.add_argument('--salt')
    args = parser.parse_args()
    if args.command == 'inspect':
        if not args.url and not args.boot:
            parser.error('inspect requires --url or --boot')
        inspect_boot(args.boot or Path('download'), args.work, url=args.url)
    else:
        package_boot(args.stock, args.kernel, args.output, args.manifest,
                     unsigned=args.unsigned, key_b64=os.environ.get('AVB_PRIVATE_KEY_B64', ''), salt=args.salt)


if __name__ == '__main__':
    main()
