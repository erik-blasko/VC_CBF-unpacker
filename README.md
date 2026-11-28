# Vietcong CBF Unpacker v1.0.2

Python unpacker for CBF archives from the game **Vietcong** (2003, Pterodon/Illusion Softworks).

Correctly handles **multi-chunk LZW compression** — a known issue in other CBF extraction tools (`cbfext`, Dragon UnPACKer) where only the first LZW chunk is decompressed, producing truncated files.

## What it does

- Extracts all files from `.CBF` archives with full multi-chunk LZW decompression
- Decrypts encrypted file tables (ZBL1 retail archives)
- Decrypts uncompressed file data
- Pure Python — no compiled dependencies

## The multi-chunk problem

Larger files in CBF archives are split into multiple consecutive LZW chunks. Each chunk has a 12-byte header (`[..]` magic + sizes). Most existing tools read only the first chunk, resulting in truncated DDS textures, broken BES models, and incomplete BMP images. This unpacker reads all chunks.

## Download

Get the latest version from the [Releases](https://github.com/erik-blasko/VC_Unpacker-cbf/releases) page:

- **`cbf_unpacker.exe`** — standalone Windows executable, no Python needed
- **`cbf_unpacker.py`** — Python script for any platform

## Requirements

- **Windows .exe:** none (Windows 10 or newer, 64-bit)
- **Python script:** Python 3.6 or newer, no additional dependencies (standard library only)

## Usage

All commands below are for **Windows PowerShell** (or Command Prompt). On Linux/macOS, the syntax is the same.

### Using the .exe

**Double-click:** opens an interactive prompt. Type a command and press Enter. The window stays open for more commands until you close it or type `exit`.

```
cbf D:\Games\Vietcong> vietcong_cz_01.cbf .unpacked\VC
cbf D:\Games\Vietcong> addons\reddawn\reddawn.cbf --filter .bes
cbf D:\Games\Vietcong> vietcong_101.cbf --list
```

| Command | Description |
|---------|-------------|
| `<file.cbf> [output_dir] [options]` | Extract an archive (same options as below). Without `output_dir`, files go to a `.unpacked` folder next to the archive. |
| `cd <folder>` | Change the current folder |
| `help` / `help options` | Show help / all options |
| `cls` | Clear the screen |
| `exit` | Close the program |

You can drag a `.cbf` file into the window to paste its path. Commands copied from this README (`python cbf_unpacker.py ...`) also work as typed.

**Drag & drop:** drag one or more `.cbf` files onto `cbf_unpacker.exe` in Explorer. Each archive is extracted into a `.unpacked` folder next to it, and the interactive prompt opens afterwards.

**Command line:** in PowerShell or Command Prompt, the .exe takes the same arguments as the Python script. Replace `python cbf_unpacker.py` in the examples below with `cbf_unpacker.exe`:

```powershell
.\cbf_unpacker.exe vietcong_cz_01.cbf .unpacked/VC
.\cbf_unpacker.exe addons/reddawn/reddawn.cbf --list
```

Tip: put `cbf_unpacker.exe` into your Vietcong folder (or anywhere on your `PATH`) so the archive paths stay short.

### Windows security warnings

The .exe is not code-signed, so Windows and browsers do not recognize it yet:

- **Browser** ("not commonly downloaded"): choose *Keep* / *Keep anyway*.
- **SmartScreen** ("Windows protected your PC"): click *More info* → *Run anyway*.
- Alternatively, right-click the file → *Properties* → check *Unblock* → *OK*.

Some antivirus programs also flag PyInstaller-built executables (false positive). You can compare the file with the SHA-256 checksum listed in the release notes, use the Python script instead, or build the .exe yourself (see [Building the .exe](#building-the-exe)).

### Extract entire CBF archive

```bash
python cbf_unpacker.py <file.cbf> <output_dir>
```

### Extract only specific file types

```bash
python cbf_unpacker.py <file.cbf> <output_dir> --filter .dds
python cbf_unpacker.py <file.cbf> <output_dir> --filter .bes
```

### List contents without extracting

```bash
python cbf_unpacker.py <file.cbf> --list
```

### Example: Extract the full game

Assuming Vietcong is installed in `<VCDIR>` and you want to extract to `<VCDIR>/.unpacked`.

CBF filenames contain a language code (`cz` = Czech, `en` = English, `de` = German, etc.). Replace `cz` with your language version in the commands below.

```bash
cd <VCDIR>

# Main game (replace "cz" with your language code, e.g. "en", "de", "fr")
python cbf_unpacker.py vietcong_cz_01.cbf .unpacked/VC
python cbf_unpacker.py vietcong_cz_02.cbf .unpacked/VC
python cbf_unpacker.py vietcong_cz_dub.cbf .unpacked/VC
python cbf_unpacker.py vietcong_cz_gsp.cbf .unpacked/VC
python cbf_unpacker.py vietcong_cz_xtl.cbf .unpacked/VC

# Patches
python cbf_unpacker.py vietcong_101.cbf .unpacked/VC/Patches/101
python cbf_unpacker.py vietcong_120.cbf .unpacked/VC/Patches/120
python cbf_unpacker.py vietcong_130.cbf .unpacked/VC/Patches/130
python cbf_unpacker.py vietcong_140.cbf .unpacked/VC/Patches/140
python cbf_unpacker.py vietcong_150.cbf .unpacked/VC/Patches/150
python cbf_unpacker.py vietcong_160.cbf .unpacked/VC/Patches/160

# DLC — Fist Alpha (replace "cze" with your language code)
python cbf_unpacker.py addons/fistalpha/fistalpha_01.cbf .unpacked/FA
python cbf_unpacker.py addons/fistalpha/fistalpha_02.cbf .unpacked/FA
python cbf_unpacker.py addons/fistalpha/fistalpha_03.cbf .unpacked/FA
python cbf_unpacker.py addons/fistalpha/fistalpha_cze_dub.cbf .unpacked/FA
python cbf_unpacker.py addons/fistalpha/fistalpha_cze_gen.cbf .unpacked/FA
python cbf_unpacker.py addons/fistalpha/fistalpha_cze_snd.cbf .unpacked/FA
python cbf_unpacker.py addons/fistalpha/fistalpha_cze_xtl.cbf .unpacked/FA

# DLC — Red Dawn
python cbf_unpacker.py addons/reddawn/reddawn.cbf .unpacked/RD
```

### Use as a library

```python
from cbf_unpacker import parse_cbf, extract_file, LZW_MAGIC

entries = parse_cbf('vietcong_cz_01.cbf')
with open('vietcong_cz_01.cbf', 'rb') as f:
    for entry in entries:
        data, chunks = extract_file(f, entry['offset'], entry['size'])
        # write data to disk
```

## Building the .exe

The release executable is built with [PyInstaller](https://pyinstaller.org/):

```powershell
python -m pip install pyinstaller
python -m PyInstaller --onefile --console --name cbf_unpacker --version-file version_info.txt cbf_unpacker.py
```

The result is written to `dist\cbf_unpacker.exe`.

## Tested on

| Archive | Files | Size | Errors |
|---------|-------|------|--------|
| vietcong_cz_01.cbf | 17,192 | 1,204.8 MB | 0 |
| vietcong_cz_02.cbf | 6,984 | 674.6 MB | 0 |
| vietcong_cz_dub.cbf | 3,061 | 104.2 MB | 0 |
| vietcong_cz_gsp.cbf | 3,771 | 46.2 MB | 0 |
| vietcong_cz_xtl.cbf | 7,019 | 2.0 MB | 0 |
| setup.cbf | 67 | 1.4 MB | 0 |
| Patches (101–160) | 4,173 | 173.3 MB | 0 |
| Fist Alpha (all) | 13,637 | 1,251.8 MB | 0 |
| Red Dawn | 5,036 | 550.3 MB | 0 |
| **Total** | **60,940** | **4,008.6 MB** | **0** |

## Credits

- **Luigi Auriemma** — `cbfext.c` and `unlzw.c` (GPLv2) — table decryption and LZW algorithm
- **Romop5** — [vietcong-unpacker](https://github.com/Romop5/vietcong-unpacker) — CBF format documentation
- **OpenVietcong** — [vc-spec](https://github.com/OpenVietcong/vc-spec) — file format specifications

## License

GPLv2 (derived from cbfext.c and unlzw.c by Luigi Auriemma)
