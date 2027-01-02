# FLIRT Signature Generation & Optimization Guidelines

This document defines the uniform pattern filtering standard for `sigdb-source`, records the empirical rationale behind each threshold, and describes how to generate reproducible packs for future maintenance.

## 1. Standard Parameters (All Architectures & Libraries)

Every `<library>.pat` file in `sigdb-source` must satisfy the following invariants (enforced by `.scripts/linter.py`):

| Parameter | Value | Enforced in |
|---|---|---|
| Minimum fixed prelude bytes (`--min-fixed-bytes`) | `16` (of 32 bytes) | `generate-pat.py`, `archive-to-pat.py`, `linter.py` |
| Minimum CRC16 length (`--min-crc-len`) | `4` bytes | `generate-pat.py`, `archive-to-pat.py`, `linter.py` |
| Maximum postlude length (`--max-postlude`) | `16` bytes (`flirt.node.optimize=1`) | `generate-pat.py`, `archive-to-pat.py`, `linter.py` |
| Deflate compression (`flirt.sig.deflate`) | `true` (v10 `.sig`) | `generate-sig.py` |
| Non-native / boilerplate filtering | Strip C++/CLI (`03300100`), `fcn.`/`sub.`/`loc.`/`case.`, catch/thunk stubs | `generate-pat.py`, `archive-to-pat.py`, `linter.py` |
| 3rd-party OSS packs (`--strip-crt-stl`) | Strip inlined CRT/STL symbols (`__scrt_*`, `std::*`, `_ZSt*`, etc.) | `archive-to-pat.py`, `generate-pat.py` |

## 2. Why These Exact Thresholds

A FLIRT signature matches a function across three sequential regions:

```text
[ bytes 0..31: prelude ] [ bytes 32..(32+crc_len-1): CRC16 ] [ bytes (32+crc_len)..: postlude ]
```

The CRC16 terminates at the **first wildcard byte** (typically a `call`, RIP-relative `lea`, or global reference) at or after offset `32`.

### Empirical comparison across all 75 historical packs

Evaluated across 60 multi-architecture binaries (~117k functions: 22 pure negative controls across Delphi, VB6, Go, Rust, Zig, Nim, MinGW, Borland C++, Pascal, and Dart; 11 unstripped-to-stripped ground-truth ELF binaries; and 27 real PE/ELF positive controls across `x86/32`, `x86/64`, `arm/32`, `arm/64`, `mips/32`, `mips/64`), compiled with `rz-sign` and verified end-to-end with `rizin`:

| Configuration | `.pat` MB | `.sig` MB (`Δ`) | Packs OK | Neg-Control FPs | GT TPs | GT User FPs | GT Wrong-Lib FPs | Pos Hits | PE ARM64 Hits | `Fs` Time PE64 (`dev`) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Unfiltered upstream baseline (pre-2022 broken tails) | 237.4 | 47.46 | 75/75 | 6 | 1,291 | 0 | 167 | 1,164 | 293 | 2.76s |
| `fix>=16, crc>=7`, unfixed tails | 85.0 | 17.27 (`-63.6%`) | 74/75 | 0 | 280 | 0 | 3 | 132 | 7 | — |
| `fix>=16, crc>=7`, `--no-postlude` (`optimize=2`) | 51.4 | 7.93 (`-83.3%`) | 74/75 | 0 | 677 | 0 | 11 | 530 | 55 | 0.39s |
| `fix>=16, crc>=7`, fixed postlude `<=16B` | 60.0 | 10.29 (`-78.3%`) | 74/75 | 0 | 627 | 0 | 4 | 488 | 48 | 0.58s |
| **`fix>=16, crc>=4`, fixed postlude `<=16B` (adopted)** | **83.7** | **14.47 (`-69.5%`)** | **75/75** | **0** | **895** | **0** | **4** | **683** | **95** | **0.79s** |
| `fix>=16, crc>=4`, fixed postlude `<=64B` | 108.5 | 23.28 (`-50.9%`) | 75/75 | 0 | 847 | 0 | 4 | 627 | 81 | 1.44s |
| `fix>=16, crc>=4`, `--no-postlude` (`optimize=2`) | 70.0 | 10.72 (`-77.4%`) | 75/75 | 0 | 952 | 0 | 15 | 742 | 108 | 0.59s |

Key takeaways:

1. **Why `crc_len >= 4` (not `0` and not `7`):**
   - `crc_len == 0` short functions (`<= 32` bytes) caused **100%** of pure negative-control FPs (`6/6`), **96.4%** (`162/168`) of ground-truth wrong-library FPs (e.g., `sha1_init` matching `ubuntu-libc6:ctime`), and MFC/catch-stub FPs on MSVC binaries.
   - `crc_len` in `1..3` still leaked wrong-library FPs and `2x` function-swallowing boundary corruption.
   - With a `<=16B` postlude, `crc_len >= 4` already reaches the exact wrong-library FP floor (`4`, all 112-byte x86-64 System V `va_start` variadic prologues that no `crc_len <= 80` stops) and `0` boundary swallows, while recovering **`+42.7%` more ground-truth TPs** and **`+98%` more PE ARM64 hits** than `crc >= 7`.
   - On 4-byte fixed-width ISAs (ARM64), `crc_len` is always a multiple of 4 (`0, 4, 8, ...`). Requiring `crc >= 7` acts as `crc >= 8`, dropping all `crc=4` signatures and emptying `pe/arm/64/VisualStudio2019`.
2. **Why postlude `<= 16` bytes (not `0` and not `64`):**
   - Without postludes (`--no-postlude`), `crc4..11` functions sharing a prologue up to their first post-32 relocation leak wrong-library FPs (`WLib`: `15` at `crc4`, `11` at `crc7`). A `<=16B` postlude clears the 1–6 byte relocation at `32 + crc_len` on 99.95% of entries and eliminates all non-variadic wrong-library FPs.
   - Keeping the old `64B` postlude default inflates `.sig` size by `+67%` (`23.28` vs `13.92 MB`), slows non-streaming `Fs` by `~1.8x`, and drops `-5.4%` of true positives due to minor-version codegen drift 50–100 bytes into a function, with zero FP reduction.
3. **Why pre-Nov-2022 packs needed `--fix-shifted-postlude`:**
   - Before Rizin commit `223574e4c4` (Nov 1, 2022, `tb->offset = i -> k` in `librz/sign/create.c`), `rz-sign` wrote tail-byte offsets relative to byte `32` instead of `32 + crc_len`, prepending `crc_len` extra `..` wildcards to postludes.
   - At match time, `librz/sign/flirt.c` checks `32 + crc_len + tail_byte->offset`, shifting reads by `+crc_len` bytes and causing 59 of the original 75 packs to fail on every long `crc > 0` function.
   - `.scripts/linter.py` now fails if `>= 95%` of `crc_len >= 9` postludes in a pack have `leading_dots >= crc_len` (gating at `crc_len >= 9` avoids false alarms from legitimate 4- or 8-byte relocations immediately following short CRCs).
4. **Why C++/CLI (`03300100`) entries are stripped from native PE packs:**
   - MSVC `.lib` distributions include `msvcmrt.lib` C++/CLI managed IL stubs starting with `03 30 01 00` (`CorILMethod_FatFormat`), which are not x86/x64 machine code.
5. **Combined 178-pack verification (`75` historical + `24` Alpine `v3.21` + `65` MSYS2 + `14` Conan MSVC = `17.64 MB` `.sig` total):**
   - Verified end-to-end in `rizin` across all 63 corpus binaries (22 pure non-target negative controls totaling 91,148 functions, 13 ground-truth binaries, and 28 real PE/ELF positive controls) plus stripped PE32/PE64 MinGW static-linked test binaries: `0` pure-negative FPs, `0` ground-truth user-code FPs, `0` `2x` function swallows, and `100%` exact TP matches on static-linked ELF `zlib` (`52/52`), MSYS2 PE64 `zlib` (`27/27`), and MSYS2 PE32 `zstd` (`104/104`).

## 3. Generating New Packs

### From static archives (`.a`, `.lib`, `.apk`, `.pkg.tar.zst`) — Recommended

Use `.scripts/archive-to-pat.py` (pure Python 3 standard library, no external dependencies):

```bash
# Example: Alpine Linux v3.21 musl static library (ELF x86_64)
python3 .scripts/archive-to-pat.py \
  --format elf --arch x86 --bits 64 \
  --min-fixed-bytes 16 --min-crc-len 4 --max-postlude 16 \
  --strip-crt-stl \
  -i x86_64_zlib-static-1.4-r0.apk \
  -o elf/x86/64/musl-v3.21-zlib/musl-v3.21-zlib.pat

# Example: MSYS2 UCRT64 static library (PE/COFF x86_64)
python3 .scripts/archive-to-pat.py \
  --format pe --arch x86 --bits 64 \
  --min-fixed-bytes 16 --min-crc-len 4 --max-postlude 16 \
  --strip-crt-stl \
  -i mingw-w64-ucrt-x86_64-zlib-1.4-3-any.pkg.tar.zst \
  -o pe/x86/64/ucrt64-zlib/ucrt64-zlib.pat

# Example: ConanCenter / MSVC static library (.lib, multiple versions merged)
python3 .scripts/archive-to-pat.py \
  --format pe --arch x86 --bits 64 \
  --min-fixed-bytes 16 --min-crc-len 4 --max-postlude 16 \
  --strip-crt-stl \
  -i path/to/v1/zlib.lib -i path/to/v2/zlib.lib \
  -o pe/x86/64/msvc-conan-zlib/msvc-conan-zlib.pat
```

Omit `--strip-crt-stl` only when generating **CRT / libc / C++ standard library** packs (`VisualStudio*`, `winsdk`, `ubuntu-libc6`, `ubuntu-libstdc++-*`, `ubuntu-libc++-*`, `android-ndk`).

### Filtering or merging existing `.pat` files

```bash
python3 .scripts/generate-pat.py \
  --min-fixed-bytes 16 --min-crc-len 4 --max-postlude 16 \
  --overwrite -i raw.pat -o library.pat
```

Add `--fix-shifted-postlude` **only** when repairing legacy `.pat` files generated by Rizin prior to Nov 1, 2022 (`223574e4c4`).

## 4. Per-Ecosystem Provenance Notes

Keep the FLIRT thresholds (`16 / crc4 / 16B`) identical across ecosystems; document ABI or compiler differences in `<library>.description` and `<library>.src.sha1`:

- **Alpine Linux (`musl-v3.21-*`):** Official `dl-cdn.alpinelinux.org/alpine/v3.21/main/{x86_64,aarch64,armv7}/` `*-static-*.apk` packages (GCC + musl, typically `-Os`/`-O2`). Use `--strip-crt-stl`.
- **MSYS2 (`mingw64-*`, `ucrt64-*`, `mingw32-*`, `clangarm64-*`):** Official `repo.msys2.org/mingw/{mingw64,ucrt64,mingw32,clangarm64}/` `*.pkg.tar.zst` packages. Separate `mingw64` (MSVCRT) from `ucrt64` (UCRT) because CRT/stdio symbols and codegen differ. Use `--strip-crt-stl`.
- **ConanCenter MSVC (`msvc-conan-*`):** Static `/MT` / `/MD` release `.lib` archives built with MSVC (`v192`–`v194`, `/O2`). Merge minor versions into one pack per library/arch and list every archive's SHA-1 in `.src.sha1`. Use `--strip-crt-stl`.
- **Ubuntu / Fedora / VisualStudio / WinSDK / Android NDK:** Keep CRT/libc/STL symbols intact (omit `--strip-crt-stl`).

## 5. Pre-PR Verification Checklist

1. Run `.scripts/linter.py .` (must pass with `0` errors).
2. Compile `.sig` files via `.scripts/generate-sig.py --rz-sign /path/to/rz-sign --source . --output build-sig` (must compile with `0` failures and `flirt.node.optimize=1`).
3. Verify on `sigdb`: run `meson setup`, `ninja install`, and `.scripts/verify-sigs-install.sh`.
4. Spot-check generated `.sig` files with `rizin` against at least one negative-control binary (different compiler/language, expecting `0` FPs) and one positive-control binary containing the target library.
