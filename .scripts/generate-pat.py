#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2021 RizinOrg <info@rizin.re>
# SPDX-FileCopyrightText: 2021 deroad <wargio@libero.it>
# SPDX-License-Identifier: LGPL-3.0-only

import argparse
import sys
import os
import glob
from difflib import SequenceMatcher

DESCRIPTION = "Rizin FLIRT signature database generator for pat files"
EPILOG = """
This tool generates .pat files from one .pat or multiple .pat
Example:
	# Find arch, bits and format
	$ rz-asm -L | grep tricore
	_dA_  32         tricore     GPL3    Siemens TriCore CPU
	$ rz-bin -L | grep ELF
	bin  elf         ELF format plugin (LGPL3)  

	# Create folders and files
	$ mkdir -p sigdb-source/elf/tricore/32/mylibrary
	$ cp signatures.pat 
	$ echo "My Library Description" > sigdb-source/elf/tricore/32/mylibrary.description
	$ sha1sum tricore-lib.a > sigdb-source/elf/tricore/32/mylibrary.src.sha1

	# Resolve automatically conflicts and generate the final pat file
	$ python .scripts/generate-pat.py --auto --input /path/to/file.pat --input /path/to/file2.pat --output sigdb-source/elf/tricore/32/mylibrary/mylibrary.pat
"""

BAD_SYMBOLS_BEG = [
    "case.0x",
    "case.default.0x",
    "fcn.",
    "loc.",
    "sub.",
    "reloc.",
    "__catch$",
    "_catch_0__",
    "$LN",
    "_GLOBAL__sub_I_",
    "virtual_thunk_to_",
]
BAD_SYMBOLS_END = []
BAD_SYMBOLS_ALL = ["", "entry0", ".ef"]

CRT_STL_BEG = [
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
    "__mingw_",
    "___mingw_",
    "__cxa_",
    "__cxxabiv1",
    "std::",
    "method.std::",
]

CRT_STL_SUB = [
    "CrtImplementationDetails",
    "@std@@",
    "_std__",
    "__crt_stdio",
    "__acrt_",
    "__vcrt_",
    "__scrt_",
]


def is_bad_symbol(name, strip_crt_stl=False):
    for beg in BAD_SYMBOLS_BEG:
        if name.startswith(beg):
            return True
    for end in BAD_SYMBOLS_END:
        if name.endswith(end):
            return True
    for sym in BAD_SYMBOLS_ALL:
        if name == sym:
            return True
    if "CrtImplementationDetails" in name:
        return True
    if strip_crt_stl:
        for beg in CRT_STL_BEG:
            if name.startswith(beg):
                return True
        for sub in CRT_STL_SUB:
            if sub in name:
                return True
    return False


def is_pat(file):
    return file.endswith(".pat") and os.path.isfile(file)


def list_pat_files(path, recursive):
    if recursive:
        return [
            os.path.join(path, name)
            for name in glob.glob("**/*.pat", root_dir=path, recursive=True)
        ]
    return list(
        filter(
            is_pat,
            [
                os.path.join(path, name)
                for name in os.listdir(path)
                if os.path.isfile(os.path.join(path, name))
            ],
        )
    )


def similarity_group(grp):
    avg = 0
    cnt = 0
    for a in grp:
        for b in grp:
            if a == b:
                continue
            avg += SequenceMatcher(None, a, b).ratio()
            cnt += 1
    if cnt < 1:
        # means the names in grp are the same.
        return 1.0
    return avg / cnt


class Signature(object):
    def __init__(self, tokens, max_postlude, fix_shifted_postlude=False):
        super(Signature, self).__init__()
        self.prelude = tokens[0]
        self.crclen = tokens[1]
        self.crc16 = tokens[2]
        self.funcsize = tokens[3]

        # Parse all :offset name / ^offset name pairs before optional trailing postlude
        idx = 4
        self.sym_tokens = []
        self.offset = ""
        self.symbol = ""
        self.postlude = ""
        while idx < len(tokens):
            tok = tokens[idx]
            if not tok:
                idx += 1
                continue
            if tok.startswith((":", "^")):
                if idx + 1 < len(tokens):
                    if tok.startswith(":") and not self.symbol:
                        self.offset = tok
                        self.symbol = tokens[idx + 1]
                    self.sym_tokens.extend((tok, tokens[idx + 1]))
                idx += 2
            else:
                self.postlude = tok
                break

        # Repair pre-Nov-2022 Rizin create.c bug (commit 223574e4c4: tb->offset = i -> k)
        # where postlude offsets were stored relative to byte 32 instead of (32 + crc_len).
        if fix_shifted_postlude and self.postlude:
            crc_len_val = int(self.crclen, 16)
            if crc_len_val > 0:
                lead_dots = 0
                while (
                    lead_dots * 2 < len(self.postlude)
                    and self.postlude[lead_dots * 2 : lead_dots * 2 + 2] == ".."
                ):
                    lead_dots += 1
                if lead_dots >= crc_len_val:
                    self.postlude = self.postlude[crc_len_val * 2 :]

        if len(self.postlude) > max_postlude:
            self.postlude = self.postlude[0:max_postlude]
        self.postlude = self.postlude.rstrip(".")
        if len(self.postlude) & 1:
            self.postlude = self.postlude[:-1]

    def fixed_prelude_bytes(self):
        return sum(
            1
            for i in range(0, len(self.prelude), 2)
            if self.prelude[i : i + 2] != ".."
        )

    def crc_length_int(self):
        return int(self.crclen, 16)

    def is_cil_header(self):
        return self.prelude.startswith("03300100")

    def __lt__(self, other):
        if self.signature(False) == other.signature(False):
            return self.signature(True) < other.signature(True)
        return self.signature(False) < other.signature(False)

    def __hash__(self):
        return hash(self.signature(False))

    def __repr__(self):
        return self.signature()

    def __eq__(self, other):
        return self.signature(False) == other.signature(False)

    def __ne__(self, other):
        return not self.__eq__(other)

    def signature(self, with_symbol=True):
        sig = [self.prelude, self.crclen, self.crc16, self.funcsize]
        if with_symbol:
            sig.extend(self.sym_tokens)
        else:
            sig.append(self.offset)
        if len(self.postlude) > 0:
            sig.append(self.postlude)
        return " ".join(sig)

    def completeness(self):
        mbytes = self.prelude + self.postlude
        masked = mbytes.count(".")
        crc16len = int("0x" + self.crclen, 16)
        percentage = (masked / (len(mbytes) + crc16len)) * 100
        percentage = 100 - percentage
        return percentage


class PatFile(object):
    def __init__(self, outname, max_postlude):
        super(PatFile, self).__init__()
        self.outname = outname
        self.max_postlude = max_postlude * 2
        self.signatures = []

    def generate(self):
        old_len = len(self.signatures)
        self.signatures = list(set(self.signatures))
        self.signatures.sort()
        n_duplicates = old_len - len(self.signatures)
        with open(self.outname, "w", encoding="utf-8", newline="\n") as fp:
            for line in self.signatures:
                fp.write(line.signature() + "\n")
            fp.write("---\n")
        percentage = 0
        if old_len > 0:
            percentage = n_duplicates / old_len * 100
        print(
            "There were {} duplicates out of {} signatures (~{:.0f}%).".format(
                n_duplicates, old_len, percentage
            )
        )
        print("{} has been created".format(self.outname))

    def parse(
        self,
        filepath,
        threshold,
        verbose,
        min_fixed_bytes=16,
        min_crc_len=4,
        fix_shifted_postlude=False,
        strip_crt_stl=False,
    ):
        if verbose:
            print("Parsing {}".format(filepath))
        n_signatures = 0
        n_dropped = 0
        with open(filepath, errors="replace") as fp:
            for line in fp:
                line = line.strip()
                if line.startswith("#") or line == "":
                    # ignore any comment on unofficial pat formats
                    continue
                elif line == "---":
                    break

                toks = line.split(" ")
                if len(toks) < 6:
                    continue

                s = Signature(toks, self.max_postlude, fix_shifted_postlude)
                if is_bad_symbol(s.symbol, strip_crt_stl=strip_crt_stl):
                    if verbose:
                        print(
                            "dropping {} signature due bad symbol name".format(
                                s.signature()
                            )
                        )
                    continue

                n_signatures += 1

                if s.funcsize == "0000":
                    # drop any signature with function size of zero
                    if verbose:
                        print(
                            "dropping {} signature due function size".format(
                                s.signature()
                            )
                        )
                    n_dropped += 1
                    continue
                elif s.prelude == ("." * len(s.prelude)):
                    # drop any signature with empty pattern
                    if verbose:
                        print(
                            "dropping {} signature due bad prelude".format(
                                s.signature()
                            )
                        )
                    n_dropped += 1
                    continue
                elif s.is_cil_header():
                    if verbose:
                        print(
                            "dropping {} signature due C++/CLI IL header".format(
                                s.signature()
                            )
                        )
                    n_dropped += 1
                    continue
                elif s.fixed_prelude_bytes() < min_fixed_bytes:
                    if verbose:
                        print(
                            "dropping {} signature due fixed prelude bytes ({} < {})".format(
                                s.signature(), s.fixed_prelude_bytes(), min_fixed_bytes
                            )
                        )
                    n_dropped += 1
                    continue
                elif s.crc_length_int() < min_crc_len:
                    if verbose:
                        print(
                            "dropping {} signature due crc length ({} < {})".format(
                                s.signature(), s.crc_length_int(), min_crc_len
                            )
                        )
                    n_dropped += 1
                    continue

                percentage = s.completeness()
                if percentage < threshold:
                    if verbose:
                        print(
                            "dropping {} signature due bad threshold ({:.2f}%)".format(
                                s.signature(), percentage
                            )
                        )
                    # drop any signature that does not reach the threshold
                    n_dropped += 1
                    continue

                self.signatures.append(s)
        return (n_signatures, n_dropped)


def main():
    parser = argparse.ArgumentParser(
        usage="%(prog)s [options]",
        description=DESCRIPTION,
        epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "-d",
        "--directory",
        action="append",
        default=[],
        help="input directory containing .pat files to parse",
    )
    parser.add_argument(
        "-i", "--input", action="append", default=[], help="input .pat file to parse"
    )
    parser.add_argument(
        "-o", "--output", default="", help="path to the output file .pat"
    )
    parser.add_argument(
        "-t",
        "--threshold",
        default=0.66,
        type=float,
        help="threshold for similarity (default 0.66, and must be between 0 and 1)",
    )
    parser.add_argument(
        "-p",
        "--max-postlude",
        default=16,
        type=int,
        help="max postlude pattern size in bytes (default 16)",
    )
    parser.add_argument(
        "-m",
        "--max-masked",
        default=50,
        type=int,
        help="max masked bytes percentage (default 50%%)",
    )
    parser.add_argument(
        "--min-fixed-bytes",
        default=16,
        type=int,
        help="minimum fixed (non-wildcard) bytes in the 32-byte prelude (default 16)",
    )
    parser.add_argument(
        "--min-crc-len",
        default=4,
        type=int,
        help="minimum CRC16 length in bytes (default 4)",
    )
    parser.add_argument(
        "--fix-shifted-postlude",
        default=False,
        action="store_true",
        help="strip leading crc_len wildcards from pre-Nov-2022 rz-sign postludes (commit 223574e4c4)",
    )
    parser.add_argument(
        "--strip-crt-stl",
        default=False,
        action="store_true",
        help="drop CRT/STL runtime symbols (recommended for 3rd-party OSS library packs)",
    )
    parser.add_argument(
        "--auto",
        default=False,
        help="tries to auto resolve conflicts by comparing name similarity value against the threshold",
        action="store_true",
    )
    parser.add_argument(
        "--test",
        default=False,
        help="simulates the generation but does not create the files",
        action="store_true",
    )
    parser.add_argument(
        "--overwrite",
        default=False,
        help="allowes overwriting the output file",
        action="store_true",
    )
    parser.add_argument(
        "--verbose",
        default=False,
        help="the script output is verbose",
        action="store_true",
    )
    parser.add_argument(
        "--recursive",
        default=False,
        help="search recursively in the input directory",
        action="store_true",
    )
    args = parser.parse_args()

    if (
        len(sys.argv) == 1
        or (len(args.input) < 1 and len(args.directory) < 1)
        or len(args.output) < 1
        or args.threshold <= 0
        or args.threshold >= 1
        or args.max_postlude < 0
        or args.min_fixed_bytes < 1
        or args.min_crc_len < 0
    ):
        parser.print_help(sys.stderr)
        sys.exit(1)

    maxlen = 0
    infiles = list(args.input)
    for infile in infiles:
        if not is_pat(infile):
            print("Error: '{}' is not a .pat file.".format(infile))
            sys.exit(1)
        maxlen = max(maxlen, len(infile))

    dir_files = []
    for folder in args.directory:
        if not os.path.isdir(folder):
            print("Error: '{}' is not a directory/folder.".format(folder))
            sys.exit(1)
        dir_files += list_pat_files(folder, args.recursive)

    if os.path.isfile(args.output) and not args.overwrite and not args.test:
        print("Error: '{}' does exists. (overwrite is not allowed)".format(args.output))
        sys.exit(1)

    abs_out = os.path.abspath(args.output)
    for df in dir_files:
        if os.path.abspath(df) == abs_out:
            print("Info: removed {} from directory input files.".format(df))
        else:
            infiles.append(df)

    if len(infiles) < 1:
        print(
            "Error: no pat files has been given in input or were found in the given directories"
        )
        sys.exit(1)

    if args.verbose:
        if args.auto:
            print("threshold: {:.2f}".format(args.threshold))
            print("max postlude: {}".format(args.max_postlude))
            print("max masked: {}".format(args.max_masked))
            print("min fixed bytes: {}".format(args.min_fixed_bytes))
            print("min crc len: {}".format(args.min_crc_len))
        print("output: ", args.output)
        print("input:\n    {}".format("\n    ".join(infiles)))
    else:
        print("output:", args.output)
        print("input:  {} pat files".format(len(infiles)))

    n_signatures = 0
    n_dropped = 0
    pat = PatFile(args.output, args.max_postlude)
    for infile in infiles:
        print(
            "        {}\rparsing {}".format(" " * maxlen, infile), end="\r", flush=True
        )
        n_sigs, n_drops = pat.parse(
            infile,
            args.max_masked,
            args.verbose,
            min_fixed_bytes=args.min_fixed_bytes,
            min_crc_len=args.min_crc_len,
            fix_shifted_postlude=args.fix_shifted_postlude,
            strip_crt_stl=args.strip_crt_stl,
        )
        n_signatures += n_sigs
        n_dropped += n_drops
        maxlen = max(maxlen, len(infile))

    percentage = 0
    if n_signatures > 0:
        percentage = n_dropped / n_signatures * 100
    print(
        "        {}\rparsed a total of {} signatures and dropped {} (~{:.0f}%) signatures.".format(
            " " * maxlen, n_signatures, n_dropped, percentage
        ),
        flush=True,
    )

    if not args.test:
        pat.generate()


if __name__ == "__main__":
    main()
