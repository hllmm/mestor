# Android Skia build inputs

The private Android debug APK uses `skia-bindings 0.153.3`. Its
build logs identify prebuilt archives for ARM64 and x86-64 with
the `ganesh-gl-jpegd-jpege-pdf-vulkan` feature key. Both downloaded
archives matched the cached `libskia.a`, `libskia-bindings.a`, and
`LICENSE_SKIA` files byte-for-byte. Duplicate caches for each ABI
had the same hashes. These are build inputs for the debug package.

| Android ABI | Prebuilt archive SHA-256 |
| --- | --- |
| ARM64 | `0d917b608d03632fa8428e00ff715bbe5663f89618893a5e0265ffea3e6cf519` |
| x86-64 | `a424123841ff47e99270ac836e892686a95f27c814cd026a5bafc2e80df794b1` |

The archive key starts with rust-skia commit
`b7f043e0b1e2a850e702245de811f01df1f6b0ff`. The binding manifest
selects source tag `m153-0.101.2`, which resolves to Skia commit
`61e7ca4e99062cdd0ab69445d5963fb3365778f6`. Its root license
matches the archive's `LICENSE_SKIA`. The source pin and archive
hashes identify what to inspect and reproduce.
[rust-skia binary release](https://github.com/rust-skia/skia-binaries/releases/tag/0.153.3)
and [Skia source dependency pins](https://github.com/rust-skia/skia/blob/61e7ca4e99062cdd0ab69445d5963fb3365778f6/DEPS).

Listing the static archives with `llvm-ar t` identified object
groups for Expat, FreeType, libjpeg-turbo, libpng, Wuffs, zlib,
skcms, Android NDK cpu-features and the Vulkan memory allocator.
The review collected upstream notice files at the Skia `DEPS`
commits for Expat, FreeType, libjpeg-turbo, libpng, Wuffs, zlib
and VulkanMemoryAllocator. The exact package paths, source pins
and file hashes are in
`.validation/r5-license-sources/skia-native/component-notices/manifest.json`.

The Skia build rule sources cpu-features from the NDK. A notice
from local NDK 27.0.12077973 is retained as a candidate. The NDK
version in the upstream prebuilt container still needs confirmation.
Object names also leave header-only code and assets outside this
inventory. Preserve the complete native notice set and verify a
source rebuild before distribution.

The download URLs, archive members and individual static-file
hashes are in `.validation/r5-license-sources/skia-native/provenance.json`.
The same directory holds the object lists and the pinned Skia
`DEPS` file.

## Source staging

The local source stage contains the pinned Skia tree and seven exact
component source archives for Expat, FreeType, libjpeg-turbo, libpng,
Wuffs, zlib and VulkanMemoryAllocator. License and notice files inside
each archive matched the previously collected bytes. The source URLs,
commits and archive hashes are in
`.validation/r5-native-source-stage/manifest.json`.

The clean Android client rebuild consumed the two verified prebuilt
archives over local `file://` paths. It did not rebuild Skia from
these staged sources. Reproducing the prebuilt native inputs and
confirming the upstream NDK and other build inputs remain open.
