#!/usr/bin/env python3
"""
Vietcong CBF Unpacker
=====================
Extracts files from Vietcong .CBF archives with full multi-chunk LZW support.

Based on cbfext.c + unlzw.c by Luigi Auriemma (GPLv2).

Usage:
    python cbf_unpacker.py <file.cbf> <output_dir>
    python cbf_unpacker.py <file.cbf> <output_dir> --filter .dds
    python cbf_unpacker.py <file.cbf> --list
"""

import struct
import os
import sys
import argparse
import time
import re
import fnmatch
from pathlib import Path

# ============================================================================
# Constants
# ============================================================================

VERSION = '1.0.3'

CBF_SIGNATURE = b'BIGF'
LZW_MAGIC = b'[..]'
TABLE_KEY = bytes([0x32, 0xf3, 0x1e, 0x06, 0x45, 0x70, 0x32, 0xaa,
                   0x55, 0x3f, 0xf1, 0xde, 0xa3, 0x44, 0x21, 0xb4])

# ============================================================================
# Decryption (from cbfext.c)
# ============================================================================

def cbf_head_dec(data: bytes, row_len: int) -> bytes:
    """Decrypt file table row using 16-byte rotating key."""
    result = bytearray(data)
    e = row_len & 0xFF
    for i in range(len(result)):
        t = result[i]
        result[i] = (t ^ TABLE_KEY[e & 15]) & 0xFF
        e = t
    return bytes(result)

def cbf_file_dec(data: bytes) -> bytes:
    """Decrypt uncompressed file data."""
    length = len(data)
    t1 = length & 0xFF
    t2 = (90 - t1) & 0xFF
    result = bytearray(data)
    for i in range(length):
        result[i] = ((result[i] - t2) ^ t1) & 0xFF
    return bytes(result)

# ============================================================================
# LZW Decompression — faithful port of unlzw.c by Luigi Auriemma
# ============================================================================

UNLZW_BITS = 9
UNLZW_END = 256

def unlzw(in_data: bytes, max_size: int) -> bytes:
    """Decompress a single LZW data block."""
    out = bytearray(max_size)
    dict_data = [None] * (1 << (UNLZW_BITS + 3))

    bits = UNLZW_BITS
    ibits = 0
    dictsize = UNLZW_END + 1
    dictoff = 0
    dictlen = 0
    inlen = 0
    outlen = 0
    insize = len(in_data)

    def init():
        nonlocal bits, ibits, dictsize, dictoff, dictlen, dict_data
        bits = UNLZW_BITS
        ibits = 0
        dictsize = UNLZW_END + 1
        dictoff = 0
        dictlen = 0
        needed = 1 << (UNLZW_BITS + 3)
        while len(dict_data) < needed:
            dict_data.append(None)
        for i in range(len(dict_data)):
            dict_data[i] = None

    def expand(code):
        nonlocal outlen
        if code >= dictsize:
            return 0
        if code >= UNLZW_END:
            entry = dict_data[code]
            if entry is None:
                return 0
            off, length = entry
            if (outlen + length) > max_size:
                return -1
            for i in range(length):
                out[outlen + i] = out[off + i]
            return length
        if (outlen + 1) > max_size:
            return -1
        out[outlen] = code
        return 1

    def dictionary():
        nonlocal dictlen, dictsize, bits, dict_data
        dictlen += 1
        if dictlen > 1:
            dl = dictlen
            if (dictoff + dl) > max_size:
                dl = max_size - dictoff
            dict_data[dictsize] = (dictoff, dl)
            dictsize += 1
            if (dictsize + 1) >> bits:
                bits += 1
                needed = 1 << bits
                while len(dict_data) < needed:
                    dict_data.append(None)

    init()

    while inlen < insize:
        code = in_data[inlen] if inlen < insize else 0
        if (insize - inlen) > 1:
            code |= in_data[inlen + 1] << 8
        if (insize - inlen) > 2:
            code |= in_data[inlen + 2] << 16
        code = (code >> ibits) & ((1 << bits) - 1)

        inlen += (bits + ibits) >> 3
        ibits = (bits + ibits) & 7

        if code == UNLZW_END:
            if ibits:
                inlen += 1
            init()
            continue

        if code == dictsize:
            dictionary()
            n = expand(code)
        else:
            n = expand(code)
            dictionary()

        if n is None or n < 0:
            break

        dictoff = outlen
        dictlen = n
        outlen += n

    return bytes(out[:outlen])

# ============================================================================
# CBF Parser
# ============================================================================

def parse_cbf(cbf_path, quiet=False):
    """Parse CBF archive file table. Returns list of entry dicts."""
    entries = []
    with open(cbf_path, 'rb') as f:
        sign = f.read(4)
        if sign != CBF_SIGNATURE:
            raise ValueError(f"Not a CBF archive: {sign!r}")

        f.seek(4)
        cbf_ver = struct.unpack('<B', f.read(1))[0]
        f.read(3 + 8)  # "ZBL" + fileSize + unknown
        file_num = struct.unpack('<I', f.read(4))[0]
        file_offset = struct.unpack('<I', f.read(4))[0]
        f.read(4)  # upper 32 bits of offset

        if not quiet:
            enc = "encrypted" if cbf_ver else "unencrypted"
            print(f"  Archive: {os.path.basename(cbf_path)}")
            print(f"  Version: ZBL{cbf_ver} ({enc})")
            print(f"  Files: {file_num}")

        for i in range(file_num):
            f.seek(file_offset)
            if cbf_ver:
                row_len = struct.unpack('<H', f.read(2))[0]
                file_offset += 2
            else:
                row_len = 40

            row_data = f.read(row_len)
            file_offset += row_len

            if cbf_ver:
                row_data = cbf_head_dec(row_data, row_len)

            data_offset = struct.unpack_from('<I', row_data, 0)[0]
            data_length = struct.unpack_from('<I', row_data, 20)[0]

            if cbf_ver:
                fname_raw = row_data[40:]
            else:
                fname_raw = row_data

            fname_end = fname_raw.find(b'\x00')
            fname = fname_raw[:fname_end].decode('ascii', errors='replace') if fname_end >= 0 else fname_raw.decode('ascii', errors='replace')

            if not cbf_ver:
                fname_bytes = bytearray()
                while True:
                    c = f.read(1)
                    if not c or c == b'\x00':
                        break
                    fname_bytes.extend(c)
                fname = fname_bytes.decode('ascii', errors='replace')
                file_offset += len(fname_bytes) + 1

            entries.append({
                'filename': fname.replace('\\', '/'),
                'offset': data_offset,
                'size': data_length,
            })

    if not quiet:
        print(f"  Parsed: {len(entries)} entries")
    return entries

# ============================================================================
# File extraction
# ============================================================================

def extract_file(f, offset, expected_size):
    """
    Extract a single file from CBF with multi-chunk LZW support.
    Returns (data_bytes, num_chunks).
    """
    f.seek(offset)
    sign = f.read(4)

    if sign == LZW_MAGIC:
        # LZW compressed — read ALL chunks
        f.seek(offset)
        output = bytearray()
        chunks = 0

        while True:
            chunk_header = f.read(12)
            if len(chunk_header) < 12:
                break
            if chunk_header[:4] != LZW_MAGIC:
                break

            zlen = struct.unpack_from('<I', chunk_header, 4)[0]
            ulen = struct.unpack_from('<I', chunk_header, 8)[0]

            compressed = f.read(zlen)
            decompressed = unlzw(compressed, ulen)
            output.extend(decompressed)
            chunks += 1

            if expected_size > 0 and len(output) >= expected_size:
                break

        return bytes(output), chunks
    else:
        # Uncompressed (possibly encrypted)
        f.seek(offset)
        data = f.read(expected_size)
        data = cbf_file_dec(data)
        return data, 0

# ============================================================================
# Main
# ============================================================================

def format_size(size):
    if size >= 1024 * 1024:
        return f"{size / (1024*1024):.1f} MB"
    elif size >= 1024:
        return f"{size / 1024:.1f} KB"
    return f"{size} B"

def stdin_is_console():
    """True if a person can answer a question on stdin."""
    try:
        if not sys.stdin.isatty():
            return False
        if os.name == 'nt':
            # isatty() is also True for the NUL device on Windows.
            import ctypes
            import msvcrt
            handle = msvcrt.get_osfhandle(sys.stdin.fileno())
            mode = ctypes.c_uint()
            return bool(ctypes.windll.kernel32.GetConsoleMode(handle, ctypes.byref(mode)))
        return True
    except Exception:
        return False


def find_existing(entries, output_dir):
    """Archive entries that already exist as files in output_dir."""
    return [e['filename'] for e in entries
            if (output_dir / e['filename'].replace('/', os.sep)).is_file()]


def print_overwrite_warning(existing, total):
    print(f"\n  WARNING: {len(existing)} of {total} files already exist there:")
    for name in existing[:5]:
        print(f"    - {name}")
    if len(existing) > 5:
        print(f"    ... and {len(existing) - 5} more")
    print("  They will be replaced by the versions from this archive.")
    print("  (Extracting an older patch over a newer one restores old files.)")


def ask_yes_no(question):
    """Ask until the user answers y or n. Returns False on end of input."""
    while True:
        try:
            answer = input(f"\n  {question} (y/n) ").strip().lower()
        except EOFError:
            print()
            return False
        if answer in ('y', 'yes', 'a', 'ano', 'áno'):
            return True
        if answer in ('n', 'no', 'nie'):
            return False
        print("  Please type y or n.")


def normalize_ext(ext):
    """'dds' / '.DDS' -> '.dds'; empty -> None."""
    if not ext:
        return None
    ext = ext.strip().lower()
    return ext if ext.startswith('.') else '.' + ext


def filter_entries(entries, ext):
    if not ext:
        return entries
    return [e for e in entries if e['filename'].lower().endswith(ext)]


def print_listing(entries):
    print(f"\n  {'Size':>10}  Filename")
    print(f"  {'-'*10}  {'-'*60}")
    for e in entries:
        print(f"  {e['size']:>10}  {e['filename']}")
    print(f"\n  Total: {len(entries)} files")


def files(n, kind=None):
    """'1 file', '3 files', '1 .bes file' ..."""
    noun = 'file' if n == 1 else 'files'
    return f"{n} {kind} {noun}" if kind else f"{n} {noun}"


def prompt(text):
    """input() that returns None when the user presses Ctrl+C (or at end of
    input). Callers treat None as 'back' / 'cancel'."""
    try:
        return input(text).strip()
    except (EOFError, KeyboardInterrupt):
        # On Windows, Ctrl+C during input() first raises EOFError and the
        # KeyboardInterrupt arrives a moment later; absorb it here so it
        # does not hit whatever code runs next.
        try:
            time.sleep(0.2)
        except KeyboardInterrupt:
            pass
        print()
        return None


def split_patterns(text):
    """Split pattern input on spaces/commas; double quotes group words."""
    out = []
    for q, w in re.findall(r'"([^"]*)"|([^\s,]+)', text or ''):
        p = (q or w).strip()
        if p:
            out.append(p)
    return out


def select_entries(entries, patterns):
    """Entries matching any of the patterns (case-insensitive).
    '*.dds'       file type          '*ak47*'     part of the path
    'g/weapons/*' folder             'hud_1.tga'  exact file name or path
    A pattern without wildcards also matches a whole folder."""
    pats = [p.replace('\\', '/').lower().lstrip('/') for p in patterns]
    result = []
    for e in entries:
        path = e['filename'].lower()
        base = path.rsplit('/', 1)[-1]
        for p in pats:
            if any(ch in p for ch in '*?['):
                if fnmatch.fnmatchcase(path, p) or ('/' not in p and fnmatch.fnmatchcase(base, p)):
                    break
            elif path == p or base == p or path.startswith(p.rstrip('/') + '/'):
                break
        else:
            continue
        result.append(e)
    return result


def parse_numbers(text, count):
    """'1,3,5-8' -> [0, 2, 4, 5, 6, 7]. Returns None if invalid."""
    picked = []
    for part in re.split(r'[\s,]+', text.strip()):
        if not part:
            continue
        m = re.fullmatch(r'(\d+)(?:-(\d+))?', part)
        if not m:
            return None
        a = int(m.group(1))
        b = int(m.group(2) or a)
        if a > b:
            a, b = b, a
        if a < 1 or b > count:
            return None
        picked.extend(i for i in range(a - 1, b) if i not in picked)
    return picked or None


PICK_LIMIT = 50     # matches up to this many are shown numbered for picking


def choose_files(all_entries):
    """Ask for patterns, show matches, optionally pick by number.
    Returns (entries, label), or None to keep the current selection."""
    print("\n  Patterns: *.dds (type), *ak47* (part of name), g/weapons/* (folder),")
    print("  or an exact file name. Several patterns can be separated by spaces.")
    print("  * = all files, Enter or 0 = back")
    text = prompt("  Pattern(s): ")
    if not text or text == '0':
        return None
    patterns = split_patterns(text)
    if not patterns:
        return None
    if patterns == ['*']:
        return all_entries, None

    matches = select_entries(all_entries, patterns)
    label = ' '.join(patterns)
    if not matches:
        print(f"\n  No files match: {label}")
        return None

    if len(matches) == 1:
        print(f"\n  Found: {matches[0]['filename']}")
        return matches, matches[0]['filename']

    print(f"\n  Found {files(len(matches))}:")
    if len(matches) > PICK_LIMIT:
        for e in matches[:20]:
            print(f"         {e['filename']}")
        print(f"         ... and {len(matches) - 20} more")
        print(f"  (Narrow the pattern to pick single files; at most {PICK_LIMIT} can be picked by number.)")
        answer = prompt(f"\n  Use all {len(matches)} files? (y/n) ")
        if answer and answer.lower() in ('y', 'yes', 'a', 'ano', 'áno'):
            return matches, label
        return None

    width = len(str(len(matches)))
    for i, e in enumerate(matches, 1):
        print(f"    [{i:>{width}}]  {e['filename']}")
    while True:
        answer = prompt(f"\n  Pick numbers (e.g. 1,3,5-8), * = all {len(matches)}, Enter or 0 = back: ")
        if not answer or answer == '0':
            return None
        if answer == '*':
            return matches, label
        picked = parse_numbers(answer, len(matches))
        if picked is None:
            print(f"  Please type numbers between 1 and {len(matches)}.")
            continue
        chosen = [matches[i] for i in picked]
        if len(chosen) == 1:
            return chosen, chosen[0]['filename']
        return chosen, f"{len(chosen)} picked from {label}"


def interactive_menu(all_entries, output_dir, entries, label):
    """Show archive details and a menu until the user extracts or cancels.
    Returns (output_dir, entries) to extract, or None to cancel."""
    while True:
        existing = find_existing(entries, output_dir)
        size = format_size(sum(e['size'] for e in entries))

        print(f"\n  Extract to:  {output_dir.resolve()}")
        if label:
            print(f"  Files:       {files(len(entries))}, {size}  ({label})")
        else:
            print(f"  Files:       all ({files(len(entries))}, {size})")
        if existing:
            print_overwrite_warning(existing, len(entries))

        if not entries:
            print("\n  Nothing selected.")
            first = None
        elif existing:
            first = f"Extract and overwrite {files(len(existing))}"
        else:
            first = "Extract"

        print()
        if first:
            print(f"  [1] {first}")
        print("  [2] Change destination folder")
        print("  [3] Select files (by type, name or folder)")
        print("  [4] List files")
        print("  [0] Cancel")

        choice = prompt("\n  Choice: ")
        if choice is None or choice == '0':
            return None
        if choice == '1' and first:
            return output_dir, entries
        if choice == '2':
            new = prompt("\n  New destination folder (Enter or 0 = back):\n  > ")
            if new and new != '0':
                new = new.strip('"')
                output_dir = Path(os.path.expandvars(os.path.expanduser(new)))
        elif choice == '3':
            result = choose_files(all_entries)
            if result is not None:
                entries, label = result
        elif choice == '4':
            print_listing(entries)
        else:
            print("  Please choose one of the numbers above.")
        print()


def main(argv=None, prog=None, output_next_to_archive=False, confirm=False):
    parser = argparse.ArgumentParser(
        prog=prog,
        description='Vietcong CBF Unpacker - extracts files from .CBF archives')
    parser.add_argument('cbf', help='Input .CBF archive')
    parser.add_argument('output', nargs='?', default=None, help='Output directory (default: .unpacked)')
    parser.add_argument('--list', '-l', action='store_true', help='List files without extracting')
    parser.add_argument('--filter', '-f', default=None, help='Extract only files matching extension (e.g. .dds)')
    parser.add_argument('--select', '-s', action='append', metavar='PATTERN',
                        help='Extract only matching files, e.g. "*ak47*", "g/weapons/*", '
                             '"hud_1.tga" (repeatable; commas separate patterns)')
    parser.add_argument('--verbose', '-v', action='store_true', help='Show each extracted file')
    parser.add_argument('--quiet', '-q', action='store_true', help='Minimal output')
    parser.add_argument('--overwrite', '-y', action='store_true',
                        help='Overwrite existing files without asking')
    args = parser.parse_args(argv)

    if args.output is None:
        if output_next_to_archive:
            args.output = str(Path(args.cbf).resolve().parent / '.unpacked')
        else:
            args.output = '.unpacked'

    if not os.path.exists(args.cbf):
        print(f"Error: File not found: {args.cbf}")
        sys.exit(1)

    # Parse archive
    if not args.quiet:
        print(f"\nVietcong CBF Unpacker v{VERSION}")
        print(f"{'=' * 40}")
    all_entries = parse_cbf(args.cbf, quiet=args.quiet)
    ext = normalize_ext(args.filter)
    entries = filter_entries(all_entries, ext)
    labels = [f"*{ext}"] if ext else []
    if args.select:
        patterns = [p for value in args.select for p in split_patterns(value)]
        entries = select_entries(entries, patterns)
        labels += patterns
    label = ' '.join(labels) or None
    if label and not args.quiet and not confirm:
        print(f"  Selected: {files(len(entries))} ({label})")

    # List mode
    if args.list:
        print_listing(entries)
        return

    # Extract
    output_dir = Path(args.output)

    if confirm and not args.overwrite:
        # Interactive: show details and let the user choose what to do.
        choice = interactive_menu(all_entries, output_dir, entries, label)
        if choice is None:
            print("  Cancelled, nothing was extracted.")
            return
        output_dir, entries = choice
        existing = []
    else:
        existing = find_existing(entries, output_dir)

    if existing and not args.overwrite:
        # Command line: ask only when something would be overwritten.
        print(f"\n  Output folder: {output_dir.resolve()}")
        print_overwrite_warning(existing, len(entries))
        if not stdin_is_console():
            print("\n  Aborted. Use --overwrite to replace existing files.")
            sys.exit(1)
        if not ask_yes_no(f"Overwrite {len(existing)} existing files?"):
            print("  Cancelled, nothing was extracted.")
            sys.exit(1)

    if not args.quiet:
        print(f"\n  Extracting to: {output_dir.resolve()}")
        print()

    extracted = 0
    lzw_count = 0
    errors = 0
    total_bytes = 0
    start_time = time.time()

    with open(args.cbf, 'rb') as cbf_f:
        for i, entry in enumerate(entries):
            out_path = output_dir / entry['filename'].replace('/', os.sep)

            try:
                # Zero-size entries are valid empty files (e.g. developer placeholders)
                if entry['size'] == 0:
                    out_path.parent.mkdir(parents=True, exist_ok=True)
                    with open(out_path, 'wb') as out_f:
                        pass
                    extracted += 1
                    continue

                data, chunks = extract_file(cbf_f, entry['offset'], entry['size'])

                if len(data) > 0:
                    out_path.parent.mkdir(parents=True, exist_ok=True)
                    with open(out_path, 'wb') as out_f:
                        out_f.write(data)
                    extracted += 1
                    total_bytes += len(data)
                    if chunks > 0:
                        lzw_count += 1

                    if args.verbose:
                        tag = f" ({chunks} chunks)" if chunks > 1 else ""
                        print(f"  {entry['filename']}{tag}")
                    elif not args.quiet and (extracted % 500 == 0):
                        print(f"  ... {extracted} files extracted")
                else:
                    errors += 1
                    if not args.quiet:
                        print(f"  EMPTY: {entry['filename']}")
            except Exception as e:
                errors += 1
                if not args.quiet:
                    print(f"  ERROR: {entry['filename']} — {e}")

    elapsed = time.time() - start_time

    if not args.quiet:
        print(f"\n{'=' * 40}")
        print(f"  Extracted: {extracted} files ({format_size(total_bytes)})")
        print(f"  LZW compressed: {lzw_count}")
        print(f"  Errors: {errors}")
        print(f"  Time: {elapsed:.1f}s")
        print()


def launched_from_explorer():
    """True if the program owns its console window, i.e. it was started by
    double-click or drag & drop in Windows Explorer rather than from a shell."""
    if os.name != 'nt':
        return False
    try:
        import ctypes
        buf = (ctypes.c_uint * 4)()
        count = ctypes.windll.kernel32.GetConsoleProcessList(buf, 4)
    except Exception:
        return False
    # A PyInstaller one-file .exe runs as two processes (bootloader + Python).
    own = 2 if getattr(sys, 'frozen', False) else 1
    return 0 < count <= own


INTERACTIVE_HELP = """
  Paste or type the path of a .cbf file and press Enter. You will see the
  archive details and a menu to choose the destination folder, file types,
  list the files, or extract. Paths can be pasted with Ctrl+V or right-click.

  Commands:
    open            Pick .cbf files in a window
    cd <folder>     Change the current folder
    help            Show this help
    cls             Clear the screen
    exit            Close the program
"""

# Leading tokens dropped from interactive input, so that commands copied
# from the README (e.g. "python cbf_unpacker.py ...") work as typed.
_PROGRAM_TOKENS = {'python', 'python3', 'py', 'python.exe',
                   'cbf_unpacker', 'cbf_unpacker.exe', 'cbf_unpacker.py'}


def split_command(line):
    """Split a command line into arguments. Double quotes group words;
    backslashes are kept as-is (Windows paths)."""
    tokens = [q if q else w for q, w in re.findall(r'"([^"]*)"|(\S+)', line)]
    while tokens and os.path.basename(tokens[0]).lower() in _PROGRAM_TOKENS:
        tokens.pop(0)
    return tokens


def pick_cbf_files():
    """Show the standard Windows 'Open' dialog and return the selected .cbf
    paths (empty list if cancelled or not on Windows)."""
    if os.name != 'nt':
        print("  'open' is only available on Windows.")
        return []
    import ctypes
    from ctypes import wintypes

    class OPENFILENAMEW(ctypes.Structure):
        _fields_ = [
            ('lStructSize', wintypes.DWORD), ('hwndOwner', wintypes.HWND),
            ('hInstance', wintypes.HINSTANCE), ('lpstrFilter', ctypes.c_void_p),
            ('lpstrCustomFilter', ctypes.c_void_p), ('nMaxCustFilter', wintypes.DWORD),
            ('nFilterIndex', wintypes.DWORD), ('lpstrFile', ctypes.c_void_p),
            ('nMaxFile', wintypes.DWORD), ('lpstrFileTitle', ctypes.c_void_p),
            ('nMaxFileTitle', wintypes.DWORD), ('lpstrInitialDir', ctypes.c_wchar_p),
            ('lpstrTitle', ctypes.c_wchar_p), ('Flags', wintypes.DWORD),
            ('nFileOffset', wintypes.WORD), ('nFileExtension', wintypes.WORD),
            ('lpstrDefExt', ctypes.c_wchar_p), ('lCustData', wintypes.LPARAM),
            ('lpfnHook', ctypes.c_void_p), ('lpTemplateName', ctypes.c_wchar_p),
            ('pvReserved', ctypes.c_void_p), ('dwReserved', wintypes.DWORD),
            ('FlagsEx', wintypes.DWORD),
        ]

    OFN_ALLOWMULTISELECT = 0x200
    OFN_PATHMUSTEXIST = 0x800
    OFN_FILEMUSTEXIST = 0x1000
    OFN_NOCHANGEDIR = 0x8
    OFN_EXPLORER = 0x80000

    filt = ctypes.create_unicode_buffer(
        'CBF archives (*.cbf)\0*.cbf\0All files (*.*)\0*.*\0\0')
    buf = ctypes.create_unicode_buffer(65536)
    ofn = OPENFILENAMEW()
    ofn.lStructSize = ctypes.sizeof(OPENFILENAMEW)
    ofn.hwndOwner = ctypes.windll.kernel32.GetConsoleWindow()
    ofn.lpstrFilter = ctypes.addressof(filt)
    ofn.nFilterIndex = 1
    ofn.lpstrFile = ctypes.addressof(buf)
    ofn.nMaxFile = len(buf)
    ofn.lpstrInitialDir = os.getcwd()
    ofn.lpstrTitle = 'Select CBF archives to extract'
    ofn.Flags = (OFN_EXPLORER | OFN_ALLOWMULTISELECT | OFN_FILEMUSTEXIST |
                 OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR)

    if not ctypes.windll.comdlg32.GetOpenFileNameW(ctypes.byref(ofn)):
        return []
    # Result: "C:\dir\file.cbf\0\0" (one file) or "C:\dir\0a.cbf\0b.cbf\0\0"
    parts = []
    for item in buf[:].split('\0'):
        if not item:
            break
        parts.append(item)
    if len(parts) == 1:
        return parts
    return [os.path.join(parts[0], name) for name in parts[1:]]


def run_command(argv):
    """Run one extraction command without leaving the interactive session."""
    try:
        main(argv, prog='cbf', output_next_to_archive=True, confirm=True)
    except SystemExit:
        pass  # argparse errors / --help / file not found
    except KeyboardInterrupt:
        try:
            time.sleep(0.2)
        except KeyboardInterrupt:
            pass
        print("\n  Cancelled. Files extracted so far were kept.")
    except Exception as e:
        print(f"\n  ERROR: {e}")


def run_from_explorer(paths):
    """Double-click / drag & drop mode: an interactive prompt that stays open
    until the user types 'exit' or closes the window."""
    print(f"\nVietcong CBF Unpacker v{VERSION}")
    print(f"{'=' * 40}")

    # Resolve dropped files first, then start in the program's own folder
    # (Explorer and shortcuts may set a different working directory).
    paths = [os.path.abspath(p) for p in paths]
    if getattr(sys, 'frozen', False):
        home = os.path.dirname(sys.executable)
    else:
        home = os.path.dirname(os.path.abspath(__file__))
    try:
        os.chdir(home)
    except OSError:
        pass

    for path in paths:  # files dropped onto the .exe
        run_command([path])

    print(INTERACTIVE_HELP)
    while True:
        line = prompt(f"cbf {os.getcwd()}> ")
        if line is None:
            if stdin_is_console():
                continue  # Ctrl+C: ignore, the window stays open
            return        # real end of input (stdin redirected)

        tokens = split_command(line)
        if not tokens:
            continue
        cmd = tokens[0].lower()

        if cmd in ('exit', 'quit'):
            return
        elif cmd in ('help', '?', '/?'):
            if len(tokens) > 1:
                run_command(['--help'])
            else:
                print(INTERACTIVE_HELP)
        elif cmd == 'cd':
            if len(tokens) == 1:
                print(f"  {os.getcwd()}")
                continue
            try:
                os.chdir(os.path.expandvars(os.path.expanduser(' '.join(tokens[1:]))))
            except OSError as e:
                print(f"  Cannot change folder: {e.strerror}")
        elif cmd in ('open', 'browse'):
            chosen = pick_cbf_files()
            if not chosen:
                print("  No file selected.")
            for path in chosen:
                run_command([path] + tokens[1:])
                print()
        elif cmd in ('cls', 'clear'):
            os.system('cls' if os.name == 'nt' else 'clear')
        else:
            run_command(tokens)
            print()


if __name__ == '__main__':
    if launched_from_explorer():
        run_from_explorer(sys.argv[1:])
    else:
        try:
            main()
        except KeyboardInterrupt:
            print("\n  Cancelled. Files extracted so far were kept.")
            sys.exit(130)
