#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
# SPDX-License-Identifier: LGPL-3.0-only

"""Generate FLIRT .pat signatures directly from static archives (.a, .lib) or object files (.o, .obj).

Uses exact ELF (.rel/.rela) and PE/COFF (standard + BigObj) relocation tables
to mask only linker-relocated bytes, emitting clean postludes relative to
byte (32 + crc_len) capped to --max-postlude bytes (default 16).
"""

import argparse
import io
import os
import re
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
import zlib

# CRC-16/X-25 byte-swapped table matching librz/sign/flirt.c flirt_crc16() (POLY=0x8408)
CRC_TABLE = []
for _b in range(256):
    _c = _b
    for _ in range(8):
        _c = ((_c >> 1) ^ 0x8408) if (_c & 1) else (_c >> 1)
    CRC_TABLE.append(_c)

BAD_SYM_PREFIXES = (
    "case.0x",
    "case.default.0x",
    "fcn.",
    "loc.",
    "sub.",
    "reloc.",
    "$",
    ".",
    "__catch$",
    "_catch_0__",
    "_GLOBAL__sub_I_",
    "virtual_thunk_to_",
    "non-virtual thunk to ",
    "??_G",
    "??_E",
)

BAD_SYM_EXACT = {"", "entry0", "_start", "_init", "_fini"}

# CRT/STL symbols stripped from 3rd-party OSS packs when --strip-crt-stl is set
CRT_STL_PREFIXES = (
    "__scrt_",
    "_scrt_",
    "__acrt_",
    "__vcrt_",
    "__crt_",
    "_RTC_",
    "__security_check_cookie",
    "__GSHandlerCheck",
    "__chkstk",
    "___chkstk",
    "__alloca_probe",
    "__C_specific_handler",
    "__CxxFrameHandler",
    "__SEH_",
    "_SEH_",
    "__mingw_",
    "___mingw_",
    "__cxa_",
    "___cxa_",
    "__cxxabiv1",
    "___cxxabiv1",
    "_ZSt",
    "__ZSt",
    "_ZNSt",
    "__ZNSt",
    "_ZNKSt",
    "__ZNKSt",
    "_ZN9__gnu_cxx",
    "__ZN9__gnu_cxx",
    "_ZNK9__gnu_cxx",
    "__ZNK9__gnu_cxx",
    "std::",
    "method.std::",
)

CRT_STL_SUBSTRS = (
    "CrtImplementationDetails",
    "@std@@",
    "_std__",
    "__crt_stdio",
    "__acrt_",
    "__vcrt_",
    "__scrt_",
)

# ELF constants
ELFMAG = b"\x7fELF"
ELFCLASS32 = 1
ELFCLASS64 = 2
ELFDATA2LSB = 1
ELFDATA2MSB = 2

SHT_PROGBITS = 1
SHT_SYMTAB = 2
SHT_RELA = 4
SHT_REL = 9
SHF_EXECINSTR = 0x4
STT_FUNC = 2
STB_LOCAL = 0

EM_386 = 3
EM_MIPS = 8
EM_ARM = 40
EM_X86_64 = 62
EM_AARCH64 = 183

ELF_ARCH_MAP = {
    ("x86", 32): (EM_386, ELFCLASS32),
    ("x86", 64): (EM_X86_64, ELFCLASS64),
    ("arm", 32): (EM_ARM, ELFCLASS32),
    ("arm", 64): (EM_AARCH64, ELFCLASS64),
    ("mips", 32): (EM_MIPS, ELFCLASS32),
    ("mips", 64): (EM_MIPS, ELFCLASS64),
}

# COFF constants (verified against librz/bin/format/coff/coff_specs.h and winnt.h)
COFF_MACHINE_I386 = 0x014C
COFF_MACHINE_AMD64 = 0x8664
COFF_MACHINE_ARMNT = 0x01C4
COFF_MACHINE_ARM64 = 0xAA64

COFF_ARCH_MAP = {
    ("x86", 32): COFF_MACHINE_I386,
    ("x86", 64): COFF_MACHINE_AMD64,
    ("arm", 32): COFF_MACHINE_ARMNT,
    ("arm", 64): COFF_MACHINE_ARM64,
}

# Standard BigObj ClassID {D1BAA1C7-BAEE-4BA9-AF20-FAF66AA4DCB8} in mixed-endian bytes
COFF_BIGOBJ_CLASSID = bytes([
    0xC7, 0xA1, 0xBA, 0xD1, 0xEE, 0xBA, 0xA9, 0x4B,
    0xAF, 0x20, 0xFA, 0xF6, 0x6A, 0xA4, 0xDC, 0xB8,
])

IMAGE_SCN_CNT_CODE = 0x00000020
IMAGE_SCN_MEM_EXECUTE = 0x20000000
IMAGE_SCN_LNK_NRELOC_OVFL = 0x01000000
IMAGE_SYM_CLASS_EXTERNAL = 2
IMAGE_SYM_CLASS_STATIC = 3


def flirt_crc16(data: bytes) -> int:
    if not data:
        return 0
    crc = 0xFFFF
    tbl = CRC_TABLE
    for b in data:
        crc = (crc >> 8) ^ tbl[(crc ^ b) & 0xFF]
    crc = (~crc) & 0xFFFF
    return ((crc << 8) | (crc >> 8)) & 0xFFFF


def sanitize_symbol(name: str) -> str:
    """Sanitize symbol name to valid non-whitespace printable FLIRT token."""
    out = []
    for ch in name:
        if "!" <= ch <= "~":
            out.append(ch)
        else:
            out.append("_")
    s = "".join(out)
    return s[:255]


def is_filtered_symbol(name: str, strip_crt_stl: bool) -> bool:
    if not name or name in BAD_SYM_EXACT:
        return True
    for pfx in BAD_SYM_PREFIXES:
        if name.startswith(pfx):
            return True
    if "CrtImplementationDetails" in name:
        return True
    if strip_crt_stl:
        for pfx in CRT_STL_PREFIXES:
            if name.startswith(pfx):
                return True
        for sub in CRT_STL_SUBSTRS:
            if sub in name:
                return True
    return False


def format_pat_line(
    code: bytes,
    mask: bytearray,
    name: str,
    is_local: bool,
    min_fixed: int,
    min_crc: int,
    max_postlude: int,
) -> str:
    """Format a single FLIRT .pat line or return '' if filtered out."""
    fsize = len(code)
    if fsize < 32 + min_crc or fsize > 0xFFFF:
        return ""

    # Reject C++/CLI managed IL fat method headers in native packs
    if code[:4] == b"\x03\x30\x01\x00":
        return ""

    # Prelude: first 32 bytes
    fixed = 0
    pre_parts = []
    for i in range(32):
        if mask[i]:
            pre_parts.append(f"{code[i]:02X}")
            fixed += 1
        else:
            pre_parts.append("..")
    if fixed < min_fixed:
        return ""

    # CRC16: contiguous non-wildcard bytes starting at offset 32 (max 255)
    crc_max = min(fsize - 32, 255)
    crc_len = 0
    while crc_len < crc_max and mask[32 + crc_len]:
        crc_len += 1
    if crc_len < min_crc:
        return ""

    crc16 = flirt_crc16(code[32 : 32 + crc_len])

    # Postlude: bytes starting at (32 + crc_len), capped at max_postlude bytes
    post = ""
    if max_postlude > 0:
        start = 32 + crc_len
        end = min(fsize, start + max_postlude)
        if end > start:
            post_parts = [
                f"{code[i]:02X}" if mask[i] else ".."
                for i in range(start, end)
            ]
            post = "".join(post_parts).rstrip(".")
            if len(post) & 1:
                post = post[:-1]

    sym_tok = ":0000@" if is_local else ":0000"
    line = f"{''.join(pre_parts)} {crc_len:02X} {crc16:04X} {fsize:04X} {sym_tok} {name}"
    if post:
        line += " " + post
    return line


def elf_reloc_mask_range(e_machine: int, r_type: int, r_off: int):
    """Return (start_offset, byte_width) to mask for an ELF relocation."""
    if r_type == 0:
        return (r_off, 0)
    if e_machine == EM_X86_64:
        if r_type in (1, 24, 25, 33):  # 64-bit relocs
            return (r_off, 8)
        if r_type in (12, 13):  # 16-bit
            return (r_off, 2)
        if r_type in (14, 15):  # 8-bit
            return (r_off, 1)
        return (r_off, 4)
    if e_machine == EM_386:
        if r_type in (20, 21):
            return (r_off, 2)
        if r_type in (22, 23):
            return (r_off, 1)
        return (r_off, 4)
    if e_machine == EM_AARCH64:
        if r_type in (257, 260):  # ABS64, PREL64
            return (r_off, 8)
        if r_type in (259, 262):  # ABS16, PREL16
            return (r_off, 2)
        # All AArch64 instruction relocations modify fields inside a 4-byte aligned instruction
        return (r_off & ~3, 4)
    if e_machine == EM_ARM:
        if r_type in (11, 52, 102, 103):  # 16-bit Thumb
            return (r_off, 2)
        return (r_off, 4)
    if e_machine == EM_MIPS:
        if r_type in (18,):  # R_MIPS_64
            return (r_off, 8)
        return (r_off & ~3, 4)
    return (r_off, 4)


def extract_elf_object(
    data: bytes,
    target_arch: str,
    target_bits: int,
    min_fixed: int,
    min_crc: int,
    max_postlude: int,
    strip_crt_stl: bool,
    include_local: bool,
):
    """Extract FLIRT .pat lines from an ELF relocatable object (.o)."""
    if len(data) < 52 or data[:4] != ELFMAG:
        return []
    ei_class = data[4]
    ei_data = data[5]
    if ei_data not in (ELFDATA2LSB, ELFDATA2MSB):
        return []
    endian = "<" if ei_data == ELFDATA2LSB else ">"

    expected = ELF_ARCH_MAP.get((target_arch, target_bits))
    if expected is None:
        return []
    exp_machine, exp_class = expected
    if ei_class != exp_class:
        return []

    if ei_class == ELFCLASS64:
        if len(data) < 64:
            return []
        e_type, e_machine, _, _, _, e_shoff, _, _, _, _, e_shentsize, e_shnum, _ = struct.unpack_from(
            endian + "HHIQQQIHHHHHH", data, 16
        )
    else:
        e_type, e_machine, _, _, _, e_shoff, _, _, _, _, e_shentsize, e_shnum, _ = struct.unpack_from(
            endian + "HHIIIIIHHHHHH", data, 16
        )

    if e_machine != exp_machine or e_shoff == 0 or e_shnum == 0:
        return []

    # Parse section headers
    sections = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        if off + e_shentsize > len(data):
            return []
        if ei_class == ELFCLASS64:
            sh = struct.unpack_from(endian + "IIQQQQIIQQ", data, off)
        else:
            sh = struct.unpack_from(endian + "IIIIIIIIII", data, off)
        sections.append({
            "type": sh[1],
            "flags": sh[2],
            "offset": sh[4],
            "size": sh[5],
            "link": sh[6],
            "info": sh[7],
            "entsize": sh[9],
        })

    # Map target section index -> list of (mask_off, width)
    sec_relocs = {}
    for sec in sections:
        if sec["type"] not in (SHT_REL, SHT_RELA):
            continue
        target_shndx = sec["info"]
        entsz = sec["entsize"] or (24 if (ei_class == ELFCLASS64 and sec["type"] == SHT_RELA) else (16 if ei_class == ELFCLASS64 else (12 if sec["type"] == SHT_RELA else 8)))
        if entsz == 0 or sec["offset"] + sec["size"] > len(data):
            continue
        rel_list = sec_relocs.setdefault(target_shndx, [])
        pos = sec["offset"]
        end = pos + sec["size"]
        while pos + entsz <= end:
            if ei_class == ELFCLASS64:
                r_offset, r_info = struct.unpack_from(endian + "QQ", data, pos)
                r_type = r_info & 0xFFFFFFFF
            else:
                r_offset, r_info = struct.unpack_from(endian + "II", data, pos)
                r_type = r_info & 0xFF
            ms, mw = elf_reloc_mask_range(e_machine, r_type, r_offset)
            if mw > 0:
                rel_list.append((ms, mw))
            pos += entsz

    # Collect functions from SHT_SYMTAB
    lines = []
    for sec in sections:
        if sec["type"] != SHT_SYMTAB:
            continue
        str_idx = sec["link"]
        if str_idx >= len(sections):
            continue
        str_sec = sections[str_idx]
        strtab = data[str_sec["offset"] : str_sec["offset"] + str_sec["size"]]
        entsz = sec["entsize"] or (24 if ei_class == ELFCLASS64 else 16)
        pos = sec["offset"]
        end = min(pos + sec["size"], len(data))

        while pos + entsz <= end:
            if ei_class == ELFCLASS64:
                st_name, st_info, _, st_shndx, st_value, st_size = struct.unpack_from(
                    endian + "IBBHQQ", data, pos
                )
            else:
                st_name, st_value, st_size, st_info, _, st_shndx = struct.unpack_from(
                    endian + "IIIBBH", data, pos
                )
            pos += entsz

            sym_type = st_info & 0xF
            sym_bind = st_info >> 4
            if sym_type != STT_FUNC or st_size < 32 + min_crc or st_shndx == 0 or st_shndx >= len(sections):
                continue
            if sym_bind == STB_LOCAL and not include_local:
                continue

            tsec = sections[st_shndx]
            if tsec["type"] != SHT_PROGBITS or not (tsec["flags"] & SHF_EXECINSTR):
                continue

            # Extract NUL-terminated symbol name
            if st_name >= len(strtab):
                continue
            nul = strtab.find(b"\x00", st_name)
            raw_name = strtab[st_name : nul if nul != -1 else len(strtab)].decode("latin1")
            name = sanitize_symbol(raw_name)
            if is_filtered_symbol(name, strip_crt_stl):
                continue

            func_off = st_value & ~1 if e_machine == EM_ARM else st_value
            code_start = tsec["offset"] + func_off
            code_end = code_start + st_size
            if code_end > tsec["offset"] + tsec["size"] or code_end > len(data):
                continue

            code = data[code_start:code_end]
            mask = bytearray(b"\x01" * st_size)
            for ms, mw in sec_relocs.get(st_shndx, ()):
                rel_lo = ms - func_off
                rel_hi = rel_lo + mw
                if rel_hi <= 0 or rel_lo >= st_size:
                    continue
                for k in range(max(0, rel_lo), min(st_size, rel_hi)):
                    mask[k] = 0

            pat_line = format_pat_line(
                code, mask, name, sym_bind == STB_LOCAL, min_fixed, min_crc, max_postlude
            )
            if pat_line:
                lines.append(pat_line)
    return lines


def coff_reloc_mask_range(machine: int, r_type: int, r_off: int):
    """Return (start_offset, byte_width) to mask for a COFF relocation."""
    if r_type == 0:
        return (r_off, 0)
    if machine == COFF_MACHINE_AMD64:
        if r_type == 1:  # ADDR64
            return (r_off, 8)
        if r_type == 10:  # SECTION
            return (r_off, 2)
        if r_type == 12:  # SECREL7
            return (r_off, 1)
        return (r_off, 4)
    if machine == COFF_MACHINE_I386:
        if r_type in (1, 2, 10):  # DIR16, REL16, SECTION
            return (r_off, 2)
        if r_type == 13:  # SECREL7
            return (r_off, 1)
        return (r_off, 4)
    if machine == COFF_MACHINE_ARM64:
        if r_type == 0x000E:  # ADDR64
            return (r_off, 8)
        if r_type == 0x000D:  # SECTION
            return (r_off, 2)
        if r_type in (3, 4, 5, 6, 7, 9, 10, 11, 15, 16):  # instruction relocs
            return (r_off & ~3, 4)
        return (r_off, 4)
    if machine == COFF_MACHINE_ARMNT:
        if r_type in (4, 9, 14):  # BRANCH11, BLX11, SECTION
            return (r_off, 2)
        return (r_off, 4)
    return (r_off, 4)


def extract_coff_object(
    data: bytes,
    target_arch: str,
    target_bits: int,
    min_fixed: int,
    min_crc: int,
    max_postlude: int,
    strip_crt_stl: bool,
    include_local: bool,
):
    """Extract FLIRT .pat lines from a PE/COFF object (.obj / MinGW .o), including BigObj."""
    if len(data) < 20:
        return []
    exp_machine = COFF_ARCH_MAP.get((target_arch, target_bits))
    if exp_machine is None:
        return []

    sig1, sig2 = struct.unpack_from("<HH", data, 0)
    bigobj = False
    if sig1 == 0 and sig2 == 0xFFFF:
        # Either short import header (Version=0) or BigObj (Version>=2, ClassID matches)
        if len(data) < 56:
            return []
        ver, machine = struct.unpack_from("<HH", data, 4)
        classid = data[12:28]
        if ver < 2 or classid != COFF_BIGOBJ_CLASSID:
            return []
        bigobj = True
        n_sections, sym_ptr, n_syms = struct.unpack_from("<III", data, 44)
        sec_off = 56
        sym_size = 20
    else:
        machine, n_sections, _, sym_ptr, n_syms, opt_hdr_sz, _ = struct.unpack_from("<HHIIIHH", data, 0)
        sec_off = 20 + opt_hdr_sz
        sym_size = 18

    if machine != exp_machine or n_sections == 0 or sym_ptr == 0 or n_syms == 0:
        return []

    # String table sits right after symbol table
    strtab_off = sym_ptr + n_syms * sym_size
    if strtab_off + 4 > len(data):
        return []
    strtab_size = struct.unpack_from("<I", data, strtab_off)[0]
    strtab = data[strtab_off : min(strtab_off + strtab_size, len(data))]

    def read_sym_name(raw8: bytes) -> str:
        zero, off = struct.unpack_from("<II", raw8, 0)
        if zero == 0:
            if off >= len(strtab):
                return ""
            nul = strtab.find(b"\x00", off)
            return strtab[off : nul if nul != -1 else len(strtab)].decode("latin1")
        return raw8.split(b"\x00", 1)[0].decode("latin1")

    # Parse sections (40 bytes each)
    sections = []
    for i in range(n_sections):
        off = sec_off + i * 40
        if off + 40 > len(data):
            return []
        (
            raw_name,
            _vsize,
            _vaddr,
            raw_sz,
            raw_ptr,
            reloc_ptr,
            _ln_ptr,
            n_relocs,
            _n_ln,
            chars,
        ) = struct.unpack_from("<8sIIIIIIHHI", data, off)
        is_code = bool(chars & (IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE))
        sections.append({
            "raw_sz": raw_sz,
            "raw_ptr": raw_ptr,
            "reloc_ptr": reloc_ptr,
            "n_relocs": n_relocs,
            "chars": chars,
            "is_code": is_code,
        })

    # Collect per-section code symbols (1-based section numbers in COFF)
    sec_funcs = {}
    idx = 0
    while idx < n_syms:
        off = sym_ptr + idx * sym_size
        if off + sym_size > len(data):
            break
        raw8 = data[off : off + 8]
        if bigobj:
            val, sec_num, sym_type, sclass, n_aux = struct.unpack_from("<IiHBB", data, off + 8)
        else:
            val, sec_num, sym_type, sclass, n_aux = struct.unpack_from("<IhHBB", data, off + 8)
        idx += 1 + n_aux

        if sec_num <= 0 or sec_num > n_sections:
            continue
        sec = sections[sec_num - 1]
        if not sec["is_code"] or sec["raw_sz"] == 0:
            continue
        if sclass not in (IMAGE_SYM_CLASS_EXTERNAL, IMAGE_SYM_CLASS_STATIC):
            continue
        if sclass == IMAGE_SYM_CLASS_STATIC and not include_local:
            continue

        raw_name = read_sym_name(raw8)
        # Skip section symbols (e.g., .text, .text$mn) and labels without function type unless external
        if not raw_name or raw_name.startswith("."):
            continue
        is_func_type = (sym_type & 0x30) == 0x20
        if sclass == IMAGE_SYM_CLASS_STATIC and not is_func_type:
            continue
        # On i386 COFF, C symbols carry a leading underscore in some libs; keep exact symbol name
        name = sanitize_symbol(raw_name)
        if is_filtered_symbol(name, strip_crt_stl):
            continue
        sec_funcs.setdefault(sec_num - 1, []).append((val, name, sclass == IMAGE_SYM_CLASS_STATIC))

    lines = []
    for sec_idx, flist in sec_funcs.items():
        sec = sections[sec_idx]
        raw_ptr = sec["raw_ptr"]
        raw_sz = sec["raw_sz"]
        if raw_ptr + raw_sz > len(data):
            continue

        # Parse section relocations (10 bytes each, handle IMAGE_SCN_LNK_NRELOC_OVFL)
        relocs = []
        rptr = sec["reloc_ptr"]
        rcnt = sec["n_relocs"]
        if rptr > 0 and (rcnt > 0 or (sec["chars"] & IMAGE_SCN_LNK_NRELOC_OVFL)):
            start_r = 0
            if (sec["chars"] & IMAGE_SCN_LNK_NRELOC_OVFL) and rcnt == 0xFFFF:
                if rptr + 10 <= len(data):
                    rcnt = struct.unpack_from("<I", data, rptr)[0]
                    start_r = 1
            for ri in range(start_r, rcnt):
                roff = rptr + ri * 10
                if roff + 10 > len(data):
                    break
                r_vaddr, _sym_i, r_type = struct.unpack_from("<IIH", data, roff)
                ms, mw = coff_reloc_mask_range(machine, r_type, r_vaddr)
                if mw > 0:
                    relocs.append((ms, mw))

        # Sort symbols by offset to infer function boundaries
        flist.sort(key=lambda x: (x[0], x[2], x[1]))
        # Deduplicate aliases at identical offset (keep first non-local)
        uniq = []
        for val, name, is_loc in flist:
            if not uniq or uniq[-1][0] != val:
                uniq.append((val, name, is_loc))

        for fi, (f_off, name, is_loc) in enumerate(uniq):
            next_off = uniq[fi + 1][0] if (fi + 1 < len(uniq)) else raw_sz
            if next_off <= f_off or next_off > raw_sz:
                continue
            code = data[raw_ptr + f_off : raw_ptr + next_off]
            fsize = len(code)
            if fsize < 32 + min_crc:
                continue

            mask = bytearray(b"\x01" * fsize)
            for ms, mw in relocs:
                rel_lo = ms - f_off
                rel_hi = rel_lo + mw
                if rel_hi <= 0 or rel_lo >= fsize:
                    continue
                for k in range(max(0, rel_lo), min(fsize, rel_hi)):
                    mask[k] = 0

            # Strip trailing non-relocated x86 alignment padding (0xCC int3, 0x90 nop)
            # Do not strip 0x00 since tail-call rel32 placeholders end in 0x00 bytes.
            if machine in (COFF_MACHINE_AMD64, COFF_MACHINE_I386):
                trim = fsize
                while trim > 32 + min_crc and mask[trim - 1] and code[trim - 1] in (0xCC, 0x90):
                    trim -= 1
                if trim < fsize:
                    code = code[:trim]
                    mask = mask[:trim]
                    fsize = trim

            pat_line = format_pat_line(
                code, mask, name, is_loc, min_fixed, min_crc, max_postlude
            )
            if pat_line:
                lines.append(pat_line)
    return lines


def iter_ar_members(data: bytes):
    """Yield raw bytes of each object member inside an ar/.a/.lib archive."""
    if not data.startswith(b"!<arch>\n"):
        yield data
        return
    pos = 8
    n = len(data)
    while pos + 60 <= n:
        hdr = data[pos : pos + 60]
        if hdr[58:60] != b"`\n":
            break
        name_field = hdr[0:16].decode("latin1").strip()
        try:
            size = int(hdr[48:58].decode("latin1").strip())
        except ValueError:
            break
        body_start = pos + 60
        body_end = body_start + size
        if body_end > n:
            break
        body = data[body_start:body_end]
        pos = body_end + (body_end & 1)

        if name_field in ("/", "//", "/SYM64/", "__.SYMDEF", "__.SYMDEF SORTED"):
            continue
        # BSD extended filename #1/<len>
        if name_field.startswith("#1/"):
            try:
                ext_len = int(name_field[3:])
                body = body[ext_len:]
            except ValueError:
                pass
        yield body


def extract_from_file(
    path: str,
    fmt: str,
    arch: str,
    bits: int,
    min_fixed: int,
    min_crc: int,
    max_postlude: int,
    strip_crt_stl: bool,
    include_local: bool,
):
    with open(path, "rb") as f:
        data = f.read()
    lines = []
    for member in iter_ar_members(data):
        if fmt == "elf":
            lines.extend(
                extract_elf_object(
                    member, arch, bits, min_fixed, min_crc, max_postlude, strip_crt_stl, include_local
                )
            )
        elif fmt == "pe":
            lines.extend(
                extract_coff_object(
                    member, arch, bits, min_fixed, min_crc, max_postlude, strip_crt_stl, include_local
                )
            )
    return lines


def unpack_package_archives(pkg_path: str, workdir: str):
    """Extract .a / .lib files from .apk, .deb, .tar.gz, .tar.xz, .tar.zst packages."""
    low = pkg_path.lower()
    if low.endswith((".a", ".lib", ".o", ".obj")):
        return [pkg_path]
    sub = tempfile.mkdtemp(dir=workdir)
    if low.endswith(".zst"):
        subprocess.check_call(["tar", "--zstd", "-xf", pkg_path, "-C", sub], stderr=subprocess.DEVNULL)
    elif low.endswith(".apk"):
        # Alpine .apk files are concatenated gzip streams (.SIGN, .PKGINFO, data);
        # decompress each stream in Python so extraction is portable across GNU and BSD tar.
        with open(pkg_path, "rb") as f:
            raw = f.read()
        pos = 0
        idx = 0
        while pos < len(raw):
            dec = zlib.decompressobj(16 + zlib.MAX_WBITS)
            try:
                chunk = dec.decompress(raw[pos:])
            except zlib.error:
                break
            try:
                with tarfile.open(fileobj=io.BytesIO(chunk), mode="r:") as tf:
                    for m in tf.getmembers():
                        if not m.isfile():
                            continue
                        bn = os.path.basename(m.name)
                        if bn.endswith((".a", ".lib")) and not bn.endswith(".dll.a"):
                            ef = tf.extractfile(m)
                            if ef is not None:
                                outp = os.path.join(sub, f"{idx:03d}_{bn}")
                                with open(outp, "wb") as outf:
                                    outf.write(ef.read())
                                idx += 1
            except tarfile.TarError:
                pass
            if not dec.unused_data:
                break
            pos = len(raw) - len(dec.unused_data)
    elif low.endswith((".tar.gz", ".tgz", ".tar.xz", ".tar.bz2", ".tar")):
        subprocess.check_call(["tar", "-xf", pkg_path, "-C", sub], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    else:
        return [pkg_path]

    found = []
    for root, _, files in os.walk(sub):
        for fn in sorted(files):
            full = os.path.join(root, fn)
            if fn.endswith((".a", ".lib")) and not fn.endswith(".dll.a") and os.path.isfile(full):
                found.append(full)
    return found


def main():
    parser = argparse.ArgumentParser(
        description="Generate FLIRT .pat signatures from ELF/COFF static archives (.a, .lib, .apk, .pkg.tar.zst)"
    )
    parser.add_argument("-i", "--input", action="append", required=True, help="Input .a/.lib/.o/.obj/.apk/.pkg.tar.zst file (repeatable)")
    parser.add_argument("-o", "--output", required=True, help="Output .pat file path")
    parser.add_argument("--format", choices=("elf", "pe"), required=True, help="Target binary format")
    parser.add_argument("--arch", choices=("x86", "arm", "mips"), required=True, help="Target architecture")
    parser.add_argument("--bits", type=int, choices=(32, 64), required=True, help="Target architecture bits")
    parser.add_argument("--min-fixed-bytes", type=int, default=16, help="Minimum fixed prelude bytes (default: 16)")
    parser.add_argument("--min-crc-len", type=int, default=4, help="Minimum CRC16 byte length (default: 4)")
    parser.add_argument("--max-postlude", type=int, default=16, help="Max postlude length in bytes (default: 16)")
    parser.add_argument("--strip-crt-stl", action="store_true", help="Strip CRT/STL runtime symbols (recommended for 3rd-party OSS packs)")
    parser.add_argument("--include-local", action="store_true", help="Include static/local function symbols")
    args = parser.parse_args()

    workdir = tempfile.mkdtemp(prefix="rz_pat_")
    try:
        all_lines = []
        for inp in args.input:
            if not os.path.isfile(inp):
                print(f"Error: input file not found: {inp}", file=sys.stderr)
                sys.exit(1)
            archives = unpack_package_archives(inp, workdir)
            for ar_path in archives:
                all_lines.extend(
                    extract_from_file(
                        ar_path,
                        args.format,
                        args.arch,
                        args.bits,
                        args.min_fixed_bytes,
                        args.min_crc_len,
                        args.max_postlude,
                        args.strip_crt_stl,
                        args.include_local,
                    )
                )
    finally:
        shutil.rmtree(workdir, ignore_errors=True)

    # Deduplicate by pattern body (prelude, crc_len, crc16, funcsize, offset, postlude)
    # preserving deterministic ordering (matching generate-pat.py semantics)
    by_key = {}
    for line in sorted(set(all_lines)):
        toks = line.split(" ")
        post = toks[6] if len(toks) > 6 else ""
        key = (toks[0], toks[1], toks[2], toks[3], toks[4], post)
        if key not in by_key:
            by_key[key] = line

    final_lines = sorted(by_key.values())
    os.makedirs(os.path.dirname(os.path.abspath(args.output)), exist_ok=True)
    with open(args.output, "w", encoding="utf-8", newline="\n") as outf:
        for line in final_lines:
            outf.write(line + "\n")
        outf.write("---\n")

    print(
        f"Generated {len(final_lines)} signatures ({len(all_lines) - len(final_lines)} duplicates removed) -> {args.output}"
    )


if __name__ == "__main__":
    main()
