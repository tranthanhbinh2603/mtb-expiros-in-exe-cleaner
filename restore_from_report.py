import argparse
import ctypes
import glob
import hashlib
import io
import os
import stat
import subprocess
import sys
import time
from typing import Any

DEFAULT_QUARANTINE_DIRS = [
    "E:\\MTB_Quarantine",
    "D:\\MTB_Quarantine",
    "C:\\MTB_Quarantine",
]


def reconfigure_output() -> None:
    for stream in (sys.stdout, sys.stderr):
        if isinstance(stream, io.TextIOWrapper):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass


def is_admin() -> bool:
    try:
        shell32: Any = ctypes.windll.shell32
        return bool(shell32.IsUserAnAdmin())
    except Exception:
        return False


def relaunch_elevated() -> int | None:
    if is_admin():
        return None
    if os.environ.get("MTB_EXPIROS_NO_ELEVATE") == "1":
        return None
    try:
        shell32: Any = ctypes.windll.shell32
        kernel32: Any = ctypes.windll.kernel32
        if "__compiled__" in globals() or getattr(sys, "frozen", False):
            target = os.path.abspath(sys.argv[0])
            params = subprocess.list2cmdline(sys.argv[1:])
        else:
            target = os.path.abspath(sys.executable)
            params = subprocess.list2cmdline(
                [os.path.abspath(sys.argv[0]), *sys.argv[1:]]
            )

        class SHELLEXECUTEINFOW(ctypes.Structure):
            _fields_ = [
                ("cbSize", ctypes.c_ulong),
                ("fMask", ctypes.c_ulong),
                ("hwnd", ctypes.c_void_p),
                ("lpVerb", ctypes.c_wchar_p),
                ("lpFile", ctypes.c_wchar_p),
                ("lpParameters", ctypes.c_wchar_p),
                ("lpDirectory", ctypes.c_wchar_p),
                ("nShow", ctypes.c_int),
                ("hInstApp", ctypes.c_void_p),
                ("lpIDList", ctypes.c_void_p),
                ("lpClass", ctypes.c_wchar_p),
                ("hkeyClass", ctypes.c_void_p),
                ("dwHotKey", ctypes.c_ulong),
                ("hIconOrMonitor", ctypes.c_void_p),
                ("hProcess", ctypes.c_void_p),
            ]

        sei = SHELLEXECUTEINFOW()
        sei.cbSize = ctypes.sizeof(SHELLEXECUTEINFOW)
        sei.fMask = 0x00000040
        sei.lpVerb = "runas"
        sei.lpFile = target
        sei.lpParameters = params
        sei.lpDirectory = os.getcwd()
        sei.nShow = 1
        if not shell32.ShellExecuteExW(ctypes.byref(sei)):
            return None
        if sei.hProcess:
            kernel32.WaitForSingleObject(ctypes.c_void_p(sei.hProcess), 0xFFFFFFFF)
            code = ctypes.c_ulong(0)
            kernel32.GetExitCodeProcess(
                ctypes.c_void_p(sei.hProcess), ctypes.byref(code)
            )
            kernel32.CloseHandle(ctypes.c_void_p(sei.hProcess))
            return int(code.value)
        return 0
    except Exception:
        return None


def enable_privileges() -> None:
    try:
        advapi32: Any = ctypes.windll.advapi32
        kernel32: Any = ctypes.windll.kernel32
    except Exception:
        return

    class LUID(ctypes.Structure):
        _fields_ = [("LowPart", ctypes.c_ulong), ("HighPart", ctypes.c_long)]

    class LUID_AND_ATTRIBUTES(ctypes.Structure):
        _fields_ = [("Luid", LUID), ("Attributes", ctypes.c_ulong)]

    class TOKEN_PRIVILEGES(ctypes.Structure):
        _fields_ = [
            ("PrivilegeCount", ctypes.c_ulong),
            ("Privileges", LUID_AND_ATTRIBUTES * 1),
        ]

    try:
        kernel32.GetCurrentProcess.restype = ctypes.c_void_p
        kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
        advapi32.OpenProcessToken.argtypes = [
            ctypes.c_void_p,
            ctypes.c_ulong,
            ctypes.POINTER(ctypes.c_void_p),
        ]
        advapi32.OpenProcessToken.restype = ctypes.c_int
        advapi32.LookupPrivilegeValueW.argtypes = [
            ctypes.c_wchar_p,
            ctypes.c_wchar_p,
            ctypes.POINTER(LUID),
        ]
        advapi32.LookupPrivilegeValueW.restype = ctypes.c_int
        advapi32.AdjustTokenPrivileges.argtypes = [
            ctypes.c_void_p,
            ctypes.c_int,
            ctypes.POINTER(TOKEN_PRIVILEGES),
            ctypes.c_ulong,
            ctypes.c_void_p,
            ctypes.c_void_p,
        ]
        advapi32.AdjustTokenPrivileges.restype = ctypes.c_int
        token = ctypes.c_void_p()
        if not advapi32.OpenProcessToken(
            kernel32.GetCurrentProcess(), 0x28, ctypes.byref(token)
        ):
            return
        try:
            for name in (
                "SeDebugPrivilege",
                "SeBackupPrivilege",
                "SeRestorePrivilege",
                "SeTakeOwnershipPrivilege",
                "SeSecurityPrivilege",
            ):
                luid = LUID()
                if not advapi32.LookupPrivilegeValueW(None, name, ctypes.byref(luid)):
                    continue
                tp = TOKEN_PRIVILEGES()
                tp.PrivilegeCount = 1
                tp.Privileges[0].Luid = luid
                tp.Privileges[0].Attributes = 2
                advapi32.AdjustTokenPrivileges(
                    token, False, ctypes.byref(tp), 0, None, None
                )
        finally:
            kernel32.CloseHandle(token)
    except Exception:
        return


def _quiet_run(args: list[str]) -> None:
    try:
        subprocess.run(
            args,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
            timeout=30,
        )
    except Exception:
        return


def fix_file_access(path: str) -> None:
    if not is_admin():
        return
    targets = []
    if os.path.exists(path):
        targets.append(path)
    parent = os.path.dirname(os.path.abspath(path))
    if parent and os.path.isdir(parent):
        targets.append(parent)
    for target in targets:
        try:
            _quiet_run(["takeown.exe", "/F", target, "/A"])
            if os.path.isdir(target):
                _quiet_run(
                    [
                        "icacls.exe",
                        target,
                        "/grant",
                        "*S-1-5-32-544:(OI)(CI)F",
                        "/C",
                        "/Q",
                    ]
                )
            else:
                _quiet_run(
                    [
                        "icacls.exe",
                        target,
                        "/grant",
                        "*S-1-5-32-544:F",
                        "/C",
                        "/Q",
                    ]
                )
                try:
                    os.chmod(target, stat.S_IWRITE | stat.S_IREAD)
                except Exception:
                    pass
        except Exception:
            continue


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            b = f.read(1024 * 1024)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def find_latest_report(quarantine_dir: str) -> str | None:
    files = glob.glob(os.path.join(quarantine_dir, "rescue_report_*.txt"))
    if not files:
        files = glob.glob(os.path.join(quarantine_dir, "*.txt"))
    if not files:
        return None
    files.sort(key=lambda p: os.path.getmtime(p), reverse=True)
    return files[0]


def resolve_report_path(arg: str | None) -> str | None:
    if arg:
        if os.path.isfile(arg):
            return os.path.abspath(arg)
        if os.path.isdir(arg):
            rep = find_latest_report(arg)
            if rep:
                return rep
            print("[!] Khong thay rescue_report_*.txt trong: %s" % arg, file=sys.stderr)
            return None
        print("[!] Duong dan bao cao khong ton tai: %s" % arg, file=sys.stderr)
        return None
    for qdir in DEFAULT_QUARANTINE_DIRS:
        if not os.path.isdir(qdir):
            continue
        rep = find_latest_report(qdir)
        if rep:
            return rep
    print(
        "[!] Khong tim thay bao cao trong cac thu muc quarantine mac dinh.",
        file=sys.stderr,
    )
    print(
        "    Hay truyen duong dan file rescue_report_*.txt hoac thu muc chua no.",
        file=sys.stderr,
    )
    return None


def parse_report(report_path: str):
    entries = []
    try:
        with open(report_path, "r", encoding="utf-8-sig", errors="replace") as f:
            for lineno, line in enumerate(f, 1):
                s = line.strip()
                if not s.startswith("[THANH CONG]") and (
                    not s.startswith("[THAT BAI]")
                ):
                    continue
                left, sep, rest = s.partition("] ")
                if not sep:
                    continue
                status = left.lstrip("[").strip()
                parts = rest.split(" | ")
                if not parts:
                    continue
                target = parts[0].strip().strip('"')
                fields = {}
                for part in parts[1:]:
                    if "=" not in part:
                        continue
                    k, v = part.split("=", 1)
                    fields[k.strip()] = v.strip()
                backup = fields.get("quarantine")
                if not backup:
                    entries.append(
                        {
                            "lineno": lineno,
                            "status": status,
                            "target": target,
                            "backup": None,
                            "error": "khong co truong quarantine",
                        }
                    )
                    continue
                entries.append(
                    {
                        "lineno": lineno,
                        "status": status,
                        "target": target,
                        "backup": backup.strip().strip('"'),
                        "fields": fields,
                    }
                )
    except OSError as e:
        print("[!] Khong doc duoc bao cao %s: %s" % (report_path, e), file=sys.stderr)
        return []
    return entries


def write_atomic(path: str, content: bytes) -> None:
    parent = os.path.dirname(os.path.abspath(path))
    try:
        os.makedirs(parent, exist_ok=True)
    except PermissionError:
        fix_file_access(parent)
        os.makedirs(parent, exist_ok=True)
    tmp = path + ".restore_tmp"
    orig_mode = None
    try:
        orig_mode = stat.S_IMODE(os.stat(path).st_mode)
    except OSError:
        pass

    def write_tmp() -> None:
        with open(tmp, "wb") as f:
            f.write(content)
            f.flush()
            os.fsync(f.fileno())

    try:
        try:
            write_tmp()
        except PermissionError:
            fix_file_access(path)
            write_tmp()
        try:
            os.replace(tmp, path)
        except PermissionError:
            try:
                os.chmod(path, stat.S_IWRITE)
            except Exception:
                pass
            try:
                os.replace(tmp, path)
            except PermissionError:
                fix_file_access(path)
                os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            try:
                os.remove(tmp)
            except Exception:
                pass
    if orig_mode is not None:
        try:
            os.chmod(path, orig_mode)
        except Exception:
            pass


def restore_one(target: str, backup: str) -> tuple[str, str]:
    if not backup or not os.path.isfile(backup):
        return "FAIL", "khong thay file backup: %s" % backup
    try:
        with open(backup, "rb") as f:
            bdata = f.read()
    except Exception as e:
        return "FAIL", "khong doc duoc backup: %s" % e
    bsha = sha256_bytes(bdata)
    if os.path.isfile(target):
        try:
            if sha256_file(target) == bsha:
                return (
                    "SKIP",
                    "file goc da giong backup; khong can ghi lai (sha=%s)" % bsha[:16],
                )
        except Exception as e:
            return "FAIL", "khong doc duoc file goc: %s" % e
    try:
        write_atomic(target, bdata)
        if not os.path.isfile(target):
            return "FAIL", "ghi xong nhung khong thay file goc"
        after = sha256_file(target)
        if after != bsha:
            return (
                "FAIL",
                "sha sau khi ghi khong khop (mong %s, nhan %s)"
                % (bsha[:16], after[:16]),
            )
        return (
            "OK",
            "da khoi phuc tu backup (sha=%s, size=%d)" % (bsha[:16], len(bdata)),
        )
    except Exception as e:
        return "FAIL", "khong ghi duoc file goc: %s" % e


def main() -> int:
    reconfigure_output()
    ap = argparse.ArgumentParser(
        description="Khoi phuc file goc tu backup .infected dua vao rescue_report_*.txt"
    )
    ap.add_argument(
        "report",
        nargs="?",
        default=None,
        help="file rescue_report_*.txt hoac thu muc chua bao cao; bo trong = tu tim moi nhat",
    )
    ap.add_argument("--lien-tuc", action="store_true", help="khong hoi gi, ghi de ngay")
    a = ap.parse_args()
    elevated_code = relaunch_elevated()
    if elevated_code is not None:
        return elevated_code
    enable_privileges()
    if not is_admin():
        print(
            "[!] CANH BAO: khong chay bang quyen Administrator; co the gap Permission denied.",
            file=sys.stderr,
        )
    report_path = resolve_report_path(a.report)
    if not report_path:
        return 2
    print("[i] Bao cao: %s" % report_path)
    entries = parse_report(report_path)
    if not entries:
        print(
            "[!] Khong co dong [THANH CONG]/[THAT BAI] hop le trong bao cao.",
            file=sys.stderr,
        )
        return 2
    t0 = time.time()
    n_ok = n_skip = n_fail = 0
    seen_targets = set()
    for e in entries:
        target = e.get("target") or ""
        backup = e.get("backup")
        key = os.path.normcase(os.path.abspath(target))
        if key in seen_targets:
            continue
        seen_targets.add(key)
        if not target:
            n_fail += 1
            print("[LOI] dong %d: khong co duong dan file goc" % e.get("lineno", 0))
            continue
        if not backup:
            n_fail += 1
            print("[LOI] %s | %s" % (target, e.get("error") or "khong co quarantine"))
            continue
        st, reason = restore_one(target, backup)
        if st == "OK":
            n_ok += 1
            print("[KHOI PHUC OK] %s <- %s | %s" % (target, backup, reason))
        elif st == "SKIP":
            n_skip += 1
            print("[BO QUA] %s | %s" % (target, reason))
        else:
            n_fail += 1
            print("[LOI] %s | %s" % (target, reason))
    print(
        "\n[=] XONG sau %.1fs: tong=%d khoi_phuc=%d bo_qua=%d loi=%d"
        % (time.time() - t0, len(seen_targets), n_ok, n_skip, n_fail)
    )
    return 0 if n_fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
