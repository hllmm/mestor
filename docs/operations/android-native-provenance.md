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

Object names leave header-only code and assets outside this inventory.
Preserve the complete native notice set and verify a source rebuild
before distribution.

The download URLs, archive members and individual static-file
hashes are in `.validation/r5-license-sources/skia-native/provenance.json`.
The same directory holds the object lists and the pinned Skia
`DEPS` file.

## Android cpu-features source and notice

The SHA-256 of each local archive above matches GitHub's release asset
digest for 0.153.3 (ARM64 asset `544312465`, x86-64 asset `544356461`).
The release workflow builds Android at API 26 using the Linux image tagged
`latest`. The matching ARM64 and x86-64 jobs completed successfully.
[Release metadata](https://api.github.com/repos/rust-skia/skia-binaries/releases/tags/0.153.3),
[release workflow](https://github.com/rust-skia/rust-skia/blob/b7f043e0b1e2a850e702245de811f01df1f6b0ff/.github/workflows/linux-binaries.yaml),
[ARM64 job](https://github.com/rust-skia/rust-skia/actions/runs/33868798108/job/101009650144),
[x86-64 job](https://github.com/rust-skia/rust-skia/actions/runs/33868798108/job/101009650446).

Extracting `libcpu-features.cpu-features.o` from each `libskia.a` with
`llvm-ar` and reading `.comment` with `llvm-readelf -p .comment` showed
the same Android Clang build `11349228`, version `17.0.2`, based on
`r487747e`. Android introduced that compiler in NDK r26c and carried it
into r26d. The upstream image Dockerfile pins r26d, making r26d the
reproduction candidate. The workflow's mutable image tag and the shared
compiler build leave the historical image digest and exact NDK package
revision unverified. [Android NDK changelog](https://github.com/android/ndk/wiki/Changelog-r26),
[upstream image Dockerfile](https://github.com/pragmatrix/rust-skia-images/blob/67952e2479ab909366e1dd944342a2491235bec6/linux/Dockerfile#L43-L55).

The `cpu-features.c`, `cpu-features.h` and `NOTICE` files from the
immutable Android source commits for r26c and r26d match byte-for-byte.
The notice also matches the copy in the local NDK 27.0.12077973. Both
source files differ in NDK 27, so the native source stage should use the
verified r26 copies for this component. The source files and comparison
are staged under `.validation/r5-license-sources/skia-native/`.
[NDK r26c source](https://android.googlesource.com/platform/ndk/+/b0deeee2751eb0f45fc46a4a158e90e394d70971/sources/android/cpufeatures/),
[NDK r26d source](https://android.googlesource.com/platform/ndk/+/e0c51f0238dd024cb65b8978ca98c54127b37d83/sources/android/cpufeatures/).

| File | SHA-256 for both NDK r26 revisions |
| --- | --- |
| `cpu-features.c` | `445d6be7ca80f3cb2fd90eb5419ada8ec5895f4e45465e8c9177821fce5a15c2` |
| `cpu-features.h` | `7867cc62277f04859e8eeb33573996f18839b577f8ec874b0818d92aeee20726` |
| `NOTICE` | `c870d52f42a8f93023b99a85fe68d02637d6b04e5f35bbcd7f98759adb4e4d49` |

## Source staging

The local source stage contains the pinned Skia tree and seven exact
component source archives for Expat, FreeType, libjpeg-turbo, libpng,
Wuffs, zlib and VulkanMemoryAllocator. License and notice files inside
each archive matched the previously collected bytes. The source URLs,
commits and archive hashes are in
`.validation/r5-native-source-stage/manifest.json`.

The clean Android client rebuild consumed the two verified prebuilt
archives over local `file://` paths. Rebuilding Skia from the staged
sources and verifying the historical build image and other build inputs
remain open.
