# Galaxy Watch 5 / Watch 5 Pro (R920)

This is an experimental BakaSU build path for SM-R920 on firmware
`R920XXS2DZG3`. It is separate from the Watch 6 and Watch 7 workflows.

## Audited inputs

- Device product: `projectxblue`; SoC: `s5e5515` / `erd5515`.
- Stock kernel release: `5.15.180-33003255-abR920XXS2DZG3` (reported by the watch).
- Samsung source archives, in merge order: R905U base source, R920 DYL6 model
  overlay, and the archive indexed for DZG3. The extracted DZG3 archive contains
  a small kernel update overlay labelled DZE1; this is recorded in the source
  manifest and still requires a successful build to confirm compatibility.
- The recovered stock config enables module signatures, module signature
  protection, symbol trimming, ThinLTO and SELinux. The build preserves these
  settings and relocates the source ABI symbol whitelist.

## R920 boot image format

The DZG3 stock boot image is Android header v2, page size 2048, with a gzip
kernel payload, ramdisk, DTB and an AVB footer. The shared boot tool now has a
v2 path that keeps those sections, recomputes the legacy boot ID, compresses the
new kernel as gzip, and rebuilds AVB metadata for the original partition size.

The manual workflow requires a direct URL to the exact stock boot image and the
kernel release reported by the target watch. The release string in this stock
kernel is a runtime placeholder, so the build must use the supplied
`KERNEL_RELEASE` value.

## Status and limits

The source is downloaded and merged, the stock config is recovered, and the
local `r920-bakasu` branch contains the initial preparation, compile, workflow
and boot-format changes. Python syntax has been checked; the test suite and a
kernel build have not been run. There is no R920 vendor-module ABI baseline yet.

Do not flash an artifact until a complete build and boot-image verification
succeed. A local AVB signature does not update Samsung's production `vbmeta`.
