#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2023 RizinOrg <info@rizin.re>
# SPDX-FileCopyrightText: 2023 deroad <wargio@libero.it>
# SPDX-License-Identifier: LGPL-3.0-only

import sys
import os
import re
import glob
import argparse


def esc(code):
    return f"\033[{code}m"


DESCRIPTION = "Rizin source signature database linter"
EPILOG = ""
TEST_XX = esc(31) + "XX" + esc(0)
TEST_OK = esc(32) + "OK" + esc(0)
VALID_META_KEYS = {
    "lang",
    "os",
    "toolchain",
    "linker_min",
    "linker_max",
    "linker_prefer_min",
    "linker_prefer_max",
}
LINKER_VER_RE = re.compile(r"^(\d+)(?:\.(\d+))?$")

MIN_FIXED_PRELUDE_BYTES = 16
MIN_CRC_LEN = 4
MAX_POSTLUDE_BYTES = 16
BANNED_SYM_PREFIXES = ("case.0x", "case.default.0x", "fcn.", "loc.", "sub.", "reloc.")


def is_empty_file(dirpath, subfpath):
    return os.path.getsize(os.path.join(dirpath, subfpath)) < 2


def is_file_of(dirpath, subfpath):
    return os.path.isfile(os.path.join(dirpath, subfpath))


def test_text(dirpath, subfpath, verbose):
    errored = False
    if not is_file_of(dirpath, subfpath):
        errored = True
        print(f"[{TEST_XX}] {subfpath}: does not exists.")
    elif is_empty_file(dirpath, subfpath):
        errored = True
        print(f"[{TEST_XX}] {subfpath}: is empty.")

    if not errored and verbose:
        print(f"[{TEST_OK}] {subfpath}")

    return errored


def test_pat(dirpath, subfpath, fmt, arch, verbose):
    if test_text(dirpath, subfpath, False):
        return True

    errored = False
    filename = os.path.join(dirpath, subfpath)
    n_sigs = 0
    has_term = False
    n_tail = 0
    n_tail_ge_crc = 0
    bad_fixed = 0
    bad_crc = 0
    bad_post = 0
    bad_cil = 0
    bad_sym = 0

    with open(filename, "r", errors="replace") as fp:
        for line_no, raw in enumerate(fp, 1):
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            if line == "---":
                has_term = True
                break
            toks = line.split(" ")
            if len(toks) < 6:
                errored = True
                print(f"[{TEST_XX}] {subfpath}:{line_no}: malformed pat line (< 6 tokens).")
                break
            pre = toks[0]
            if len(pre) == 0 or (len(pre) & 1):
                errored = True
                print(f"[{TEST_XX}] {subfpath}:{line_no}: invalid prelude length.")
                break
            try:
                crc_len = int(toks[1], 16)
                int(toks[2], 16)
                fsize = int(toks[3], 16)
            except ValueError:
                errored = True
                print(f"[{TEST_XX}] {subfpath}:{line_no}: invalid hex crc/size fields.")
                break

            if fsize == 0:
                errored = True
                print(f"[{TEST_XX}] {subfpath}:{line_no}: zero function size.")
                break

            fixed = sum(1 for i in range(0, len(pre), 2) if pre[i : i + 2] != "..")
            if fixed < MIN_FIXED_PRELUDE_BYTES:
                bad_fixed += 1
            if crc_len < MIN_CRC_LEN:
                bad_crc += 1
            if fmt == "pe" and arch == "x86" and pre.startswith("03300100"):
                bad_cil += 1

            idx = 4
            first_sym = ""
            tail = ""
            while idx < len(toks):
                t = toks[idx]
                if not t:
                    idx += 1
                    continue
                if t.startswith((":", "^")):
                    if t.startswith(":") and not first_sym and idx + 1 < len(toks):
                        first_sym = toks[idx + 1]
                    idx += 2
                else:
                    tail = t
                    break

            if not first_sym or first_sym.startswith(BANNED_SYM_PREFIXES):
                bad_sym += 1

            if tail:
                if (len(tail) & 1) or (len(tail) // 2) > MAX_POSTLUDE_BYTES:
                    bad_post += 1
                # Only check entries with crc_len >= 9 (> max 8-byte relocation width)
                # so legitimate 4/8-byte relocations right after a short CRC never
                # trigger false shifted-postlude positives.
                if crc_len >= 9:
                    n_tail += 1
                    ld = 0
                    while ld * 2 < len(tail) and tail[ld * 2 : ld * 2 + 2] == "..":
                        ld += 1
                    if ld >= crc_len:
                        n_tail_ge_crc += 1

            n_sigs += 1

    if n_sigs == 0:
        errored = True
        print(f"[{TEST_XX}] {subfpath}: contains 0 signatures.")
    if not has_term:
        errored = True
        print(f"[{TEST_XX}] {subfpath}: missing '---' terminator.")
    if bad_fixed:
        errored = True
        print(f"[{TEST_XX}] {subfpath}: {bad_fixed} entries have < {MIN_FIXED_PRELUDE_BYTES} fixed prelude bytes.")
    if bad_crc:
        errored = True
        print(f"[{TEST_XX}] {subfpath}: {bad_crc} entries have crc_len < {MIN_CRC_LEN}.")
    if bad_post:
        errored = True
        print(f"[{TEST_XX}] {subfpath}: {bad_post} entries exceed {MAX_POSTLUDE_BYTES}-byte postlude cap.")
    if bad_cil:
        errored = True
        print(f"[{TEST_XX}] {subfpath}: {bad_cil} native PE entries contain C++/CLI IL headers (03300100).")
    if bad_sym:
        errored = True
        print(f"[{TEST_XX}] {subfpath}: {bad_sym} entries have missing or banned symbol names.")
    if n_tail >= 20 and (n_tail_ge_crc / n_tail) >= 0.95:
        errored = True
        print(
            f"[{TEST_XX}] {subfpath}: {n_tail_ge_crc}/{n_tail} postludes have leading_dots >= crc_len "
            "(likely pre-Nov-2022 shifted postlude bug; run generate-pat.py --fix-shifted-postlude)."
        )

    if not errored and verbose:
        print(f"[{TEST_OK}] {subfpath} ({n_sigs} sigs)")

    return errored


def test_sha1(dirpath, subfpath, verbose):
    errored = False
    if not is_file_of(dirpath, subfpath):
        errored = True
        print(f"[{TEST_XX}] {subfpath} does not exists.")
    elif is_empty_file(dirpath, subfpath):
        errored = True
        print(f"[{TEST_XX}] {subfpath} is empty.")
    else:
        filename = os.path.join(dirpath, subfpath)
        with open(filename, "r") as fp:
            line_no = 0
            for line in fp:
                line_no += 1
                tokens = line.strip().split()
                length = len(tokens)
                if length != 2:
                    errored = True
                    print(
                        f"[{TEST_XX}] {subfpath}:{line_no}: expected 2 tokens but {length} has been parsed."
                    )
                length = len(tokens[0])
                if length != 40:
                    errored = True
                    print(
                        f"[{TEST_XX}] {subfpath}:{line_no}: hash appears to not be sha1 (expected 40 chars but had {length})"
                    )

    if not errored and verbose:
        print(f"[{TEST_OK}] {subfpath}")

    return errored


def parse_linker_ver(val):
    m = LINKER_VER_RE.match(val)
    if not m:
        return None
    major = int(m.group(1))
    minor = int(m.group(2)) if m.group(2) is not None else None
    return (major, minor)


def test_meta(dirpath, subfpath, verbose):
    if not is_file_of(dirpath, subfpath):
        return False

    errored = False
    seen = {}
    filename = os.path.join(dirpath, subfpath)
    with open(filename, "r", encoding="utf-8") as fp:
        for line_no, raw in enumerate(fp, 1):
            line = raw.strip()
            if not line:
                continue
            if "=" not in line:
                errored = True
                print(f"[{TEST_XX}] {subfpath}:{line_no}: expected key=value.")
                continue
            key, val = line.split("=", 1)
            key = key.strip()
            val = val.strip()
            if key not in VALID_META_KEYS:
                errored = True
                print(f"[{TEST_XX}] {subfpath}:{line_no}: unknown metadata key '{key}'.")
                continue
            if not val:
                errored = True
                print(f"[{TEST_XX}] {subfpath}:{line_no}: empty value for '{key}'.")
                continue
            if key in seen:
                errored = True
                print(f"[{TEST_XX}] {subfpath}:{line_no}: duplicate metadata key '{key}'.")
                continue
            if (
                key in ("linker_min", "linker_max", "linker_prefer_min", "linker_prefer_max")
                and parse_linker_ver(val) is None
            ):
                errored = True
                print(f"[{TEST_XX}] {subfpath}:{line_no}: invalid linker version '{val}'.")
                continue
            seen[key] = val

    if not seen:
        errored = True
        print(f"[{TEST_XX}] {subfpath}: is empty.")

    for lo_key, hi_key in (
        ("linker_min", "linker_max"),
        ("linker_prefer_min", "linker_prefer_max"),
    ):
        if lo_key in seen and hi_key in seen:
            lo = parse_linker_ver(seen[lo_key])
            hi = parse_linker_ver(seen[hi_key])
            if lo is not None and hi is not None:
                lo_cmp = (lo[0], lo[1] if lo[1] is not None else 0)
                hi_cmp = (hi[0], hi[1] if hi[1] is not None else 0xFFFFFFFF)
                if lo_cmp > hi_cmp:
                    errored = True
                    print(
                        f"[{TEST_XX}] {subfpath}: {lo_key} ({seen[lo_key]}) > {hi_key} ({seen[hi_key]})."
                    )

    if not errored and verbose:
        print(f"[{TEST_OK}] {subfpath}")

    return errored


def main():
    parser = argparse.ArgumentParser(
        usage="%(prog)s [options] directory",
        description=DESCRIPTION,
        epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("directory", help="path to sigdb-source")
    parser.add_argument(
        "-v", "--verbose", default=False, help="verbose", action="store_true"
    )
    args = parser.parse_args()

    if args.directory == None or not os.path.isdir(args.directory):
        print("Error: invalid arguments: path is invalid or not a folder.")
        print("usage: python linter.py /path/to/sigdb-source")
        sys.exit(1)

    has_failed = False

    root_dir = os.path.abspath(args.directory)
    for directory in os.listdir(path=root_dir):
        dirpath = os.path.join(root_dir, directory)

        if directory.startswith(".") or directory == "docs" or not os.path.isdir(dirpath):
            # ignore hidden folders and documentation directories
            continue

        for subpath in glob.glob("*/*/*", root_dir=dirpath, recursive=False):
            parts = subpath.split(os.sep)
            arch = parts[0]
            libname = os.path.basename(subpath)
            pat_path = os.path.join(subpath, libname + ".pat")
            descr_path = os.path.join(subpath, libname + ".description")
            sha1_path = os.path.join(subpath, libname + ".src.sha1")
            meta_path = os.path.join(subpath, libname + ".meta")

            if test_pat(dirpath, pat_path, directory, arch, args.verbose):
                has_failed = True

            if test_text(dirpath, descr_path, args.verbose):
                has_failed = True

            if test_sha1(dirpath, sha1_path, args.verbose):
                has_failed = True

            if test_meta(dirpath, meta_path, args.verbose):
                has_failed = True

    if has_failed:
        sys.exit(1)

    sys.exit(0)


if __name__ == "__main__":
    main()
