# Galaxy Watch BakaSU boot build

English | [简体中文](README_zh-CN.md)

This project uses GitHub Actions to build a BakaSU-enabled boot image for Galaxy Watch devices and is intended to help obtain root access. It accepts a matching Samsung stock boot image and Samsung kernel source archives, builds the kernel, and packages the result for flashing.

The project builds the boot partition only. It does not package a complete firmware set, unlock a watch, or flash a device automatically. Use a stock boot image and source archives for the same model, region, storage size, Bluetooth/LTE variant, and firmware.

Detailed notes are available for [source lookup](docs/SOURCE-LOOKUP.md), [build details](docs/BUILD.md), [Galaxy Watch 5 / Watch 5 Pro (experimental)](docs/GW5.md), [Galaxy Watch 6](docs/GW6.md), and [Galaxy Watch 8](docs/GW8.md). The Galaxy Watch 7 workflow uses the same general process.

## How to use

### 1. Fork this repository

Fork this repository to your own GitHub account. All Actions runs and repository secrets must belong to your fork. Enable GitHub Actions for the fork if GitHub prompts you to do so.

### 2. Configure the signing key

The normal build is signed with an AVB `SHA256_RSA4096` key. Add a repository secret at **Settings -> Secrets and variables -> Actions -> Secrets -> New repository secret**:

```text
Name: AVB_PRIVATE_KEY_B64
Value: Base64 of an unencrypted RSA-4096 PEM private key
```

You can also use the [signing key generator](https://gohj99.github.io/galaxy-watch-bakasu-boot-build/) to generate an RSA-4096 key in your browser, then copy the generated private key Base64 value into `AVB_PRIVATE_KEY_B64`.

PowerShell example:

```powershell
$key = Join-Path $HOME '.gw-signing\gw-avb-rsa4096.pem'
New-Item -ItemType Directory -Force (Split-Path $key) | Out-Null
if (Test-Path $key) { throw 'Key already exists; choose another path or reuse the existing key.' }
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:4096 -out $key
openssl pkey -in $key -check -noout
[Convert]::ToBase64String([IO.File]::ReadAllBytes($key)) | Set-Clipboard
```

Paste the complete clipboard value into `AVB_PRIVATE_KEY_B64`. Do not commit the PEM file or the Base64 value. The secret is required when the unsigned option is left unchecked.

### 3. Find Samsung source URLs

Open **Actions -> Find Samsung source links -> Run workflow** and enter:

| Input | Example |
| --- | --- |
| `model` | `SM-L315F` |
| `firmware` | `L315FXXS3BZF4` |
| `archive_item` | Optional, for example `14120` or a Samsung Open Source archive URL |

Open the generated **Summary** and copy the complete `source_urls` value only when the result says that dependency resolution is complete. The URLs are semicolon-separated and already ordered as base source, model overlay, and firmware updates. The workflow also uploads `source-urls.txt` when resolution succeeds.

### 4. Run a build

Open the workflow matching your watch:

- **Build Galaxy Watch 6 BakaSU boot**
- **Build Galaxy Watch 7 BakaSU boot**
- **Build Galaxy Watch 8 BakaSU boot**
- **Build Galaxy Watch 5 / Watch 5 Pro BakaSU boot (experimental)**

Select **Run workflow** and provide:

| Input | Value |
| --- | --- |
| `boot_url` | A direct URL to the matching stock boot image (`.img`, `.img.lz4`, or `.img.gz`) |
| `source_urls` | The semicolon-separated URLs copied in step 3 |
| `kernel_release` | For the experimental R920 workflow, the exact value from `uname -r` on the target watch |
| `bakasu_repository` | Optional; leave blank to use the official BakaSU repository |
| `bakasu_ref` | Optional; use a commit, branch, or tag. Leave blank for the selected repository's default branch |
| `unsigned` | Leave unchecked for the normal signed build. Selecting it is **Unsigned (not recommended; may fail; output may be incomplete): output only `boot-unsign.img`; `AVB_PRIVATE_KEY_B64` is required when unchecked (see README)** |
| `toolchain_url` | Optional direct Clang archive URL; leave blank for automatic selection |

The source URL must be a public direct download. Preview pages and login-protected links will fail. The first source archive must contain the complete kernel tree; later archives are applied in the order provided.

### 5. Download the build artifact

After a successful signed build, open the run's **Artifacts** section and download the artifact whose name starts with:

```text
AP_YYYYMMDD_HHMMSS.tar.md5
```

GitHub downloads an artifact as `AP_YYYYMMDD_HHMMSS.tar.md5.zip`. Extract it once so that the final file is `AP_YYYYMMDD_HHMMSS.tar.md5`.

The unsigned option does not create an AP archive. It only publishes `boot-unsign.img`.

### 6. Flash with Brokkr

Download and install [Brokkr Flash](https://github.com/Gabriel2392/brokkr-flash) on a computer or Android device. Connect the Galaxy Watch wirelessly and put it into **Wireless Download Mode**.

In Brokkr, select the extracted file in the **AP** field, then flash it and reboot the watch.

### 7. Install the BakaSU managers

Install the official BakaSU phone manager and watch manager:

- [BakaSU phone manager](https://github.com/gohj99/galaxy-watch-bakasu-boot-build/releases/tag/BakaSU_v4.2.0-rc3_35259)
- [BakaSU watch manager](https://github.com/gohj99/galaxy-watch-bakasu-boot-build/releases/tag/BakaSU-Wear)

The phone manager is required. Installing only the watch manager will not work. After installing both, use the phone manager to authorize the watch manager as the dynamic manager.

## What the workflow does

- Reads the kernel configuration, release, Samsung tail, and public module certificates from the supplied stock boot.
- Applies the ordered Samsung source archives and integrates BakaSU.
- Builds the ARM64 kernel and modules with a matching Clang toolchain.
- Verifies the kernel release, image layout, Samsung tail, module trust, and output size.
- Creates a signed `boot.img`, `boot.img.lz4`, and `AP_*.tar.md5` for the normal build. The companion `boot-unsign.img` is also included.
- Creates only `boot-unsign.img` for the unsigned build; it keeps the Samsung tail and fills the remaining space with zeros.

Local signing proves that the image matches your key. It does not update Samsung's production-signed `vbmeta` or make Samsung trust your key. Successful compilation does not guarantee device boot, runtime module loading, or root functionality.

## License

The original scripts, workflows, tests, and documentation are licensed under [GNU GPL v3](LICENSE). `scripts/avbtool.py` retains the AOSP MIT license; see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
