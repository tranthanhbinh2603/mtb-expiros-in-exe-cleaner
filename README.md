# MTB Expiros In-EXE Cleaner

Công cụ hỗ trợ cắt payload MTB Expiros trong các file `.exe`, `.dll`, `.scr`, `.ocx`, `.cpl`.

## Lưu ý
- Đây là 1 sản phẩm của AI - có thể sai sót.
- Không thể cứu 100% các file exe - có file exe sau khi cứu sẽ không chạy được bình thường nữa. Vì payload của virus này đã ăn vào các vị trí nội dung file exe, mà cách thức hoạt động của file này là cắt hoàn toàn payload MTB Expiros trong file.

# Các bước sử dụng

Bước 1: Chạy công cụ để cắt MTB:

- Chạy quét cơ bản để xuất ra danh sách file có thể xoá virus theo bộ nhận diện hiện tại và những file nghi nhiễm nhưng không thể cắt hiện tại

- Nếu có file nghi nhiễm mà tool không thể cắt được, bạn buộc phải chạy dự án 

Single-file Windows tool that scans `.exe`, `.dll`, `.scr`, `.ocx`, `.cpl` files and removes the
MTB/Expiros PE infector in place. It does not execute scanned files and does not use the
VirusTotal API.

## Download

Download the latest release:

**[MTB-Expiros-In-Exe-Cleaner.exe](../../releases/latest)**

Direct latest links:

```
https://github.com/tranthanhbinh2603/mtb-expiros-in-exe-cleaner/releases/latest/download/MTB-Expiros-In-Exe-Cleaner.exe
https://github.com/tranthanhbinh2603/mtb-expiros-in-exe-cleaner/releases/latest/download/MTB-Expiros-Restore-From-Report.exe
```

## Usage

Default mode accepts an optional folder (or single file) to scan and an optional `--quarantine`
destination for backups and the report. If the source is omitted, it scans all fixed and removable
drives. Both EXEs request Administrator via UAC; when run from source on a
non-admin console they relaunch themselves elevated. The elevated process also enables
backup/restore/take-ownership/debug token privileges and, on `Permission denied`, repairs the target
file/folder ACL with `takeown.exe` + `icacls.exe` before retrying. This resolves ACL-protected files
such as DriverStore and TrustedInstaller-owned files, but cannot bypass a kernel self-protection
driver (for example Malwarebytes Anti-Malware self-protection): disable that product's self-protection
or stop its service first.

```powershell
# Print built-in usage/help and exit (also supports /?)
.\MTB-Expiros-In-Exe-Cleaner.exe --help

# Scan one folder and clean infected files in place
.\MTB-Expiros-In-Exe-Cleaner.exe "D:\Downloads"

# Scan all fixed/removable drives
.\MTB-Expiros-In-Exe-Cleaner.exe

# Scan all fixed/removable drives, clean in place, save backups/report to E:\MTB_Quarantine
.\MTB-Expiros-In-Exe-Cleaner.exe --quarantine "E:\MTB_Quarantine"

# Scan one folder, clean in place, save backups/report to E:\MTB_Quarantine
.\MTB-Expiros-In-Exe-Cleaner.exe "D:\Downloads" --quarantine "E:\MTB_Quarantine"

# Same with named aliases (--out, --dest, -q, -o)
.\MTB-Expiros-In-Exe-Cleaner.exe --quarantine="E:\MTB_Quarantine"

# Extract-only mode: copy infected .exe files without cleaning or modifying the source
# No arguments after --extract-only: scan all fixed/removable drives and save to the default quarantine folder
.\MTB-Expiros-In-Exe-Cleaner.exe --extract-only

# Scan all fixed/removable drives and save to an explicit destination folder
.\MTB-Expiros-In-Exe-Cleaner.exe --extract-only --quarantine "E:\MTB_Samples"

# Scan one source folder (or file) and save to the default quarantine folder
.\MTB-Expiros-In-Exe-Cleaner.exe --extract-only "D:\Downloads"

# Scan one source and save to an explicit destination folder
.\MTB-Expiros-In-Exe-Cleaner.exe --extract-only "D:\Downloads" "E:\MTB_Samples"

# Same with the named option (`--out`, `--dest`, `-q`, `-o` are aliases)
.\MTB-Expiros-In-Exe-Cleaner.exe --extract-only "D:\Downloads" --quarantine "E:\MTB_Samples"
```

Extract-only mode scans only `.exe` files, leaves every source file untouched and writes each infected
sample with its original `.exe` name into the destination folder (`name.1.exe`, `name.2.exe`, ... on
name collisions). It verifies the copied bytes by SHA-256, writes `extract_report_*.txt` into the
destination folder, and rejects a destination folder located inside the source folder. If no
destination is passed, it uses the same default quarantine folder as the cleaner:
`MTB_Quarantine` on the first available non-C fixed/removable drive, otherwise
`C:\MTB_Quarantine` with a warning. The destination folder is excluded from the scan when scanning
whole drives, so extracted samples are not re-scanned. Use it to collect infected executable samples
without running the cleaner on the source tree.

From source:

```powershell
uv sync
uv run python mtb_expiros_in_exe_cleaner.py "D:\Downloads"
uv run python mtb_expiros_in_exe_cleaner.py --quarantine "E:\MTB_Quarantine"
uv run python mtb_expiros_in_exe_cleaner.py --extract-only
uv run python mtb_expiros_in_exe_cleaner.py --extract-only --quarantine "E:\MTB_Samples"
uv run python mtb_expiros_in_exe_cleaner.py --extract-only "D:\Downloads" "E:\MTB_Samples"
```

## Restore original files from quarantine report

`MTB-Expiros-Restore-From-Report.exe` reads `rescue_report_*.txt` and copies every
`quarantine=...` backup (`.infected`) back to the original path recorded in the log.

```powershell
# Restore using a specific report
.\MTB-Expiros-Restore-From-Report.exe "E:\MTB_Quarantine\rescue_report_20261216_225223.txt"

# Restore using the newest report in a folder
.\MTB-Expiros-Restore-From-Report.exe "E:\MTB_Quarantine"

# No argument: newest report in E:\MTB_Quarantine, D:\MTB_Quarantine, then C:\MTB_Quarantine
.\MTB-Expiros-Restore-From-Report.exe
```

- Skips files whose SHA-256 already matches the backup (does not rewrite them).
- Writes atomically and verifies SHA-256 after writing.
- Prints `[KHOI PHUC OK]`, `[BO QUA]`, `[LOI]` per file plus a summary
  `[=] XONG ...: tong=... khoi_phuc=... bo_qua=... loi=...`.
- Exit code is `0` when every entry succeeded or was skipped, `1` when an error remains.
- Run as Administrator if protected files still report `Permission denied`.

From source:

```powershell
uv run python restore_from_report.py "E:\MTB_Quarantine\rescue_report_20261216_225223.txt"
```

## What it does

- Detects the static MTB/Expiros variants and the newer random-parameter variant by extracting the
  cipher transform from the loader stub, verifying the decrypted body header and payload, and locating
  the exact injected body offset without relying on a `structural-unknown` heuristic.
- Restores the original size of the last section (including `VirtualSize`), cuts the inserted virus
  block, and keeps any original overlay bytes intact.
- Restores the entry/TLS hook and import-thunk hooks (`jmp [IAT]` redirected to scattered `.text`
  code caves, for example the `_initterm` or `memset` thunk): `__security_init_cookie` calls are
  rebuilt, TLS/epilogue and EP jump hooks are restored from the original code layout, and import
  thunks are rebuilt from the matching IAT slot (`ff 25 <disp32>`). If the original call target
  cannot be identified, the file is still cleaned but reported as `co_the_chay=KHONG`.
- Detects the 38-byte block add/sub dynamic loader variant (both in-place and copy-to-buffer
  decryptors), restores the exact last-section `VirtualSize` from the preserved `.reloc` data and
  verifies the header checksum when the original certificate table is intact.
- Copies every infected original to `MTB_Quarantine` on the first available non-C drive
  (for example `D:\MTB_Quarantine`), or to the folder passed with `--quarantine`, using `.infected`
  extension so security tools do not
  scan/block it. Duplicate names become `name.exe.1.infected`, `name.exe.2.infected`, etc.
  If no non-C drive exists, it warns and falls back to `C:\MTB_Quarantine`.
- Detects the MTB/Expiros encrypted body across the known variants and structural fallback.
- Removes the loader, hook code and encrypted body.
- Restores the last section name, flags, sizes, `SizeOfImage`, certificate directory and checksum.
- Cuts the injected payload region and restores the original overlay alignment.
- Writes the cleaned file atomically, then re-runs detection, checks the restored section header and
  hook site, and verifies the written bytes.
- Extract-only mode (`--extract-only [source] [dest]`, or `--extract-only [source] --quarantine <dest>`)
  copies infected `.exe` files with their original bytes into `<dest>` (default: quarantine folder;
  source default: all fixed/removable drives) without cleaning; prints `[DA TRICH XUAT]` per copied
  file and `[=] XONG ... (che do chi trich xuat, khong khu)` summary.
- Prints one console line per infected file with `[THANH CONG]`/`[THAT BAI]`, `co_the_chay=CO/KHONG`, reason, quarantine copy and SHA-256.
  `co_the_chay=CO` means the original image/overlay bytes were preserved and the hook was verified;
  `co_the_chay=KHONG` means virus bytes were removed but the host executable cannot be guaranteed to run
  (for example an unknown original call target at the hook site).
- Writes the same per-file results plus summary to `rescue_report_YYYYmmdd_HHMMSS.txt` in the quarantine folder.
- Does not create a second backup in the source folder; failed, unreadable, or quarantine-copy-failed files are left untouched and reported.
- Scans every reachable directory without silently skipping `$Recycle.Bin`,
  `System Volume Information`, reparse points/junctions or inaccessible directories.
  Directory reparse points are followed with cycle detection (visited target paths).
- Resolves Windows App Execution Alias reparse points (`IO_REPARSE_TAG_APPEXECLINK`, for example
  `Microsoft\WindowsApps\notepad.exe`) to their real target file and scans/copies that target;
  `nguon_thuc_te=...` is recorded in the report when the scanned path is an alias.
- Prints `[KHONG DOC DUOC]` / `[KHONG TRUY CAP]` for every file or directory that still cannot be
  read, counts them as `khong_doc_duoc=N` in the summary, and exits `1` if any remain.
- Skips `.infected`, `.nhiem`, `.khu_tmp` and known backup suffixes.

Run from an elevated PowerShell window when scanning protected locations such as `Program Files`.
If another security product locks an infected file, the tool reports the read error and continues.

## Files

| File | Purpose |
|---|---|
| `mtb_expiros_in_exe_cleaner.py` | Single-file detector and in-place cleaner |
| `restore_from_report.py` | Restores original files from `rescue_report_*.txt` + quarantine backups |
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
3. Builds `MTB-Expiros-Restore-From-Report.exe` and `MTB-Expiros-In-Exe-Cleaner.exe` with Nuitka onefile + Zig.
4. Checks EXE version metadata, PE subsystem and runs smoke tests for both EXEs.
5. Replaces the release for the current version, uploads both EXEs and marks it as Latest.

To publish a new version, update `APP_VERSION` in `mtb_expiros_in_exe_cleaner.py` and push to `main`.
