# MTB Expiros In-EXE Cleaner

Single-file Windows tool that scans `.exe`, `.dll`, `.scr`, `.ocx`, `.cpl` files and removes the
MTB/Expiros PE infector in place. It does not execute scanned files and does not use the
VirusTotal API.

## Download

Download the latest release:

**[MTB-Expiros-In-Exe-Cleaner.exe](../../releases/latest)**

Direct latest link:

```
https://github.com/tranthanhbinh2603/mtb-expiros-in-exe-cleaner/releases/latest/download/MTB-Expiros-In-Exe-Cleaner.exe
```

## Usage

The tool accepts at most one argument: a folder (or a single file) to scan. If omitted, it scans
all fixed and removable drives.

```powershell
# Scan one folder and clean infected files in place
.\MTB-Expiros-In-Exe-Cleaner.exe "D:\Downloads"

# Scan all fixed/removable drives
.\MTB-Expiros-In-Exe-Cleaner.exe
```

From source:

```powershell
uv sync
uv run python mtb_expiros_in_exe_cleaner.py "D:\Downloads"
```

## What it does

- Copies every infected original to `MTB_Quarantine` on the first available non-C drive
  (for example `D:\MTB_Quarantine`), using `.infected` extension so security tools do not
  scan/block it. Duplicate names become `name.exe.1.infected`, `name.exe.2.infected`, etc.
  If no non-C drive exists, it warns and falls back to `C:\MTB_Quarantine`.
- Detects the MTB/Expiros encrypted body across the known variants and structural fallback.
- Removes the loader, hook code and encrypted body.
- Restores the last section name, flags, sizes, `SizeOfImage`, certificate directory and checksum.
- Cuts the injected payload region and restores the original overlay alignment.
- Writes the cleaned file atomically, then re-runs detection and verifies the written bytes.
- Prints one console line per infected file with `[THANH CONG]`/`[THAT BAI]`, `co_the_chay=CO/KHONG`, reason, quarantine copy and SHA-256.
- Writes the same per-file results plus summary to `rescue_report_YYYYmmdd_HHMMSS.txt` in the quarantine folder.
- Does not create a second backup in the source folder; failed, unreadable, or quarantine-copy-failed files are left untouched and reported.
- Skips `.infected`, `.nhiem`, `.khu_tmp` and known backup suffixes.

Run from an elevated PowerShell window when scanning protected locations such as `Program Files`.
If another security product locks an infected file, the tool reports the read error and continues.

## Files

| File | Purpose |
|---|---|
| `mtb_expiros_in_exe_cleaner.py` | Single-file detector and in-place cleaner |
| `verify_python.py` | Verification framework copied from the SOLIDWORKS project |
| `.github/workflows/release.yml` | Builds the EXE with Nuitka and publishes a GitHub Release |
| `assets/app.ico` | Application icon |

## Verification

```powershell
uv sync
uv run python verify_python.py
```

## Build and CI

Push to `main` runs the release workflow:

1. Reads `APP_VERSION` from `mtb_expiros_in_exe_cleaner.py`.
2. Runs a smoke test on source using a temporary folder with a clean file.
3. Builds `MTB-Expiros-In-Exe-Cleaner.exe` with Nuitka onefile + Zig.
4. Checks EXE version metadata and PE subsystem.
5. Replaces the release for the current version and marks it as Latest.

To publish a new version, update `APP_VERSION` in `mtb_expiros_in_exe_cleaner.py` and push to `main`.
