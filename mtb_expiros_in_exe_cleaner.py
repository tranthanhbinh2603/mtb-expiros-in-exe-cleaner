import ctypes
import hashlib
import io
import os
import stat
import struct
import sys
import time
from typing import Any

from capstone import CS_ARCH_X86, CS_MODE_32, CS_MODE_64, Cs

APP_VERSION = "1.0.0"
MAX_FILE_MB = 512
SKIP_DIR_NAMES = {"$recycle.bin", "system volume information"}
DEFAULT_EXTS = (".exe", ".dll", ".scr", ".ocx", ".cpl")
SKIP_SUFFIXES = (".infected", ".nhiem", ".khu_tmp", ".khu_mtb_tmp")


def u16(b, o):
    return struct.unpack_from("<H", b, o)[0]


def u32(b, o):
    return struct.unpack_from("<I", b, o)[0]


def sha256(b):
    return hashlib.sha256(b).hexdigest()


def pe_sections(data):
    if len(data) < 64 or data[:2] != b"MZ":
        raise ValueError("khong phai PE/MZ")
    lf = u32(data, 60)
    if lf + 24 > len(data) or data[lf : lf + 4] != b"PE\x00\x00":
        raise ValueError("khong phai PE")
    mach = u16(data, lf + 4)
    nsec = u16(data, lf + 6)
    opt_size = u16(data, lf + 20)
    opt = lf + 24
    magic = u16(data, opt)
    sec = opt + opt_size
    if sec + nsec * 40 > len(data):
        raise ValueError("section table vuot file")
    out = []
    for i in range(nsec):
        p = sec + i * 40
        name = data[p : p + 8].rstrip(b"\x00")
        vsize, va, rsize, raw = struct.unpack_from("<IIII", data, p + 8)
        chars = u32(data, p + 36)
        out.append(
            {
                "name": name.decode("latin1"),
                "vsize": vsize,
                "va": va,
                "rsize": rsize,
                "raw": raw,
                "chars": chars,
            }
        )
    return {"lfanew": lf, "machine": mach, "magic": magic, "sections": out}


VARIANTS = {
    "24": (
        24,
        [
            (0, 4, 288090696),
            (4, 1, 224),
            (5, 2, -58974),
            (7, 2, -3906),
            (9, 4, -319629096),
            (13, 4, -3460017002),
            (17, 4, -3193677033),
            (21, 2, -16156),
            (23, 1, -221),
        ],
        "24-byte (A/E)",
    ),
    "29": (
        29,
        [
            (0, 1, 160),
            (1, 1, 22),
            (2, 1, -142),
            (3, 2, 4024),
            (5, 4, 2456074319),
            (9, 1, 170),
            (10, 1, -39),
            (11, 2, 36093),
            (13, 2, -32400),
            (15, 2, 54184),
            (17, 2, 54769),
            (19, 4, -865223959),
            (23, 1, 157),
            (24, 2, 5410),
            (26, 2, 52357),
            (28, 1, 19),
        ],
        "29-byte (B)",
    ),
    "11": (
        11,
        [(0, 4, 3984191051), (4, 1, -56), (5, 1, 23), (6, 1, 142), (7, 4, 3826129944)],
        "11-byte (C)",
    ),
    "14": (
        14,
        [
            (0, 2, 61571),
            (2, 4, -351053828),
            (6, 1, 69),
            (7, 1, 237),
            (8, 2, 47281),
            (10, 4, 1342706446),
        ],
        "14-byte (D)",
    ),
    "6": (6, [(0, 1, 150), (1, 4, 1212724852), (5, 1, -236)], "6-byte"),
    "33": (
        33,
        [
            (0, 4, 413162343),
            (4, 4, 3437212322),
            (8, 2, 3999),
            (10, 4, -1290379505),
            (14, 2, 21717),
            (16, 1, 168),
            (17, 2, -35620),
            (19, 4, -2777114380),
            (23, 2, 7047),
            (25, 2, 27),
            (27, 2, 14283),
            (29, 4, 562292233),
        ],
        "33-byte",
    ),
    "21": (
        21,
        [
            (0, 4, 1712402999),
            (4, 1, -88),
            (5, 1, 118),
            (6, 1, -91),
            (7, 1, -213),
            (8, 1, 138),
            (9, 1, -226),
            (10, 1, 85),
            (11, 4, -2372439578),
            (15, 2, -62428),
            (17, 2, -59878),
            (19, 2, 35),
        ],
        "21-byte",
    ),
    "9": (
        9,
        [(0, 1, 209), (1, 1, -113), (2, 4, -97725329), (6, 2, 3347), (8, 1, 41)],
        "9-byte",
    ),
}


def _apply_transform(data, period, ops, sign):
    out = bytearray(data)
    n = len(out)
    for i in range(0, n, period):
        for off, w, delta in ops:
            if i + off + w > n:
                break
            mod = 1 << 8 * w
            cur = int.from_bytes(out[i + off : i + off + w], "little")
            val = (cur + sign * delta) % mod
            out[i + off : i + off + w] = val.to_bytes(w, "little")
    return bytes(out)


def giai_ma(kind, enc):
    period, ops, _ = VARIANTS[kind]
    if len(enc) % period:
        raise ValueError("do dai khong chia het %d" % period)
    return _apply_transform(enc, period, ops, 1)


def ma_hoa(kind, plain):
    period, ops, _ = VARIANTS[kind]
    if len(plain) % period:
        raise ValueError("do dai khong chia het %d" % period)
    return _apply_transform(plain, period, ops, -1)


PLAINTEXT_HEADER = struct.pack(
    "<7I", 384408, 355836, 2752, 399672, 400264, 772548, 774144
)
SIGNATURES = {}
for _k, (_per, _ops, _label) in VARIANTS.items():
    _n = (len(PLAINTEXT_HEADER) + _per - 1) // _per * _per
    _pfx = PLAINTEXT_HEADER + b"\x00" * (_n - len(PLAINTEXT_HEADER))
    SIGNATURES[_k] = ma_hoa(_k, _pfx)[: len(PLAINTEXT_HEADER)]


def lznt1_decompress(buf, cap=2097152):
    ntdll = ctypes.WinDLL("ntdll")
    f = ntdll.RtlDecompressBuffer
    f.argtypes = [
        ctypes.c_ushort,
        ctypes.c_void_p,
        ctypes.c_ulong,
        ctypes.c_void_p,
        ctypes.c_ulong,
        ctypes.POINTER(ctypes.c_ulong),
    ]
    f.restype = ctypes.c_ulong
    sbuf = ctypes.create_string_buffer(buf, len(buf))
    dest = ctypes.create_string_buffer(cap)
    final = ctypes.c_ulong(0)
    st = f(258, dest, cap, sbuf, len(buf), ctypes.byref(final))
    if st != 0:
        raise RuntimeError("RtlDecompressBuffer status=%08x" % (st & 4294967295))
    return dest.raw[: final.value]


def xor_key(data, key):
    return bytes((b ^ key[i % len(key)] for i, b in enumerate(data)))


def png_pe_info(blob):
    if blob[:8] != b"\x89PNG\r\n\x1a\n":
        return None
    lf = u32(blob, 8)
    if lf + 24 > len(blob) or blob[lf : lf + 4] != b"\x00\x00\x00\x00":
        return None
    mach = u16(blob, lf + 4)
    nsec = u16(blob, lf + 6)
    return {
        "size": len(blob),
        "machine": mach,
        "nsec": nsec,
        "lfanew": lf,
        "sha256": sha256(blob),
    }


def _verify_candidate(data, hit, kind):
    period, _ops, _label = VARIANTS[kind]
    if hit + period > len(data):
        return None
    probe_n = (64 + period - 1) // period * period
    if hit + probe_n > len(data):
        return None
    head = giai_ma(kind, data[hit : hit + probe_n])
    size1, size2, off1, ep1, off2, ep2, total = struct.unpack_from("<7I", head, 0)
    if total < 4096 or total > 67108864:
        return None
    enc_len = (total + period - 1) // period * period
    if hit + enc_len > len(data):
        return None
    dec = giai_ma(kind, data[hit : hit + enc_len])
    if len(dec) < total:
        return None
    if not 32 <= off1 < total or off1 + size1 > total:
        return None
    if not (off2 >= off1 + size1 and off2 + size2 <= total):
        return None
    key = dec[28:60]
    blob1 = lznt1_decompress(xor_key(dec[off1 : off1 + size1], key))
    blob2 = lznt1_decompress(xor_key(dec[off2 : off2 + size2], key))
    i1, i2 = (png_pe_info(blob1), png_pe_info(blob2))
    if not i1 or not i2:
        return None
    if i1["machine"] != 332 or i2["machine"] != 34404:
        return None
    return {
        "header": [hex(x) for x in (size1, size2, off1, ep1, off2, ep2, total)],
        "total_int": total,
        "key32": key.hex(),
        "payload32": i1,
        "payload64": i2,
        "layer1_sha256": sha256(dec[:total]),
        "dec": dec[:total],
        "blob1": blob1,
        "blob2": blob2,
        "enc_len": enc_len,
    }


def _structural_detect(data, pe):
    secs = pe["sections"]
    if not secs:
        return None
    sec = secs[-1]
    opt = pe["lfanew"] + 24
    sec_align = u32(data, opt + 32) or 0x1000
    expected_soi = _align_up(sec["va"] + max(sec["vsize"], 1), sec_align)
    suspicious = (
        sec["name"].startswith("UPX1")
        or (sec["chars"] & 0xE0000000) == 0xE0000000
        or u32(data, opt + 56) != expected_soi
    )
    if not suspicious:
        return None
    sec_raw = sec["raw"]
    inf_end = sec_raw + sec["rsize"]
    if inf_end > len(data) or sec["rsize"] < 0x10000:
        return None
    try:
        pv = PEView(data)
        found = find_loader_entry(pv)
    except Exception:
        return None
    if not found:
        return None
    opt = pe["lfanew"] + 24
    file_align = u32(data, opt + 36) or 0x200
    if file_align < 0x200 or file_align > 0x10000 or file_align & (file_align - 1):
        return None
    start = sec_raw
    rem = start % file_align
    if rem:
        start += file_align - rem
    off = start
    body: int | None = None
    while off + file_align + 0x1000 <= inf_end:
        head = data[off : off + 0x80]
        if (
            sum(1 for b in head if b) >= 48
            and data[off + 0x80 : off + file_align] == b"\0" * (file_align - 0x80)
            and sum(1 for b in data[off + file_align : off + file_align + 0x1000] if b)
            >= 2048
        ):
            body = off + file_align
            break
        off += file_align
    if body is None:
        return None
    return {
        "body_file_off": body,
        "inf_end": inf_end,
        "loader_start": found["loader_start"],
        "hook_site": found["hook_site"],
        "hook_kind": found["hook_kind"],
    }


def phan_tich(data):
    res: dict[str, Any] = {"verdict": "clean", "error": None}
    if len(data) < 256 or data[:2] != b"MZ":
        res["error"] = "khong phai PE"
        return res
    try:
        pe = pe_sections(data)
    except Exception as e:
        res["error"] = str(e)
        return res
    res["pe_machine"] = pe["machine"]
    res["sections"] = [s["name"] for s in pe["sections"]]
    hits = []
    for kind, sig in SIGNATURES.items():
        st = 0
        while True:
            i = data.find(sig, st)
            if i < 0:
                break
            hits.append((i, kind))
            st = i + 1
            if len(hits) > 64:
                break
        if len(hits) > 64:
            break
    if not hits:
        try:
            struct_found = _structural_detect(data, pe)
        except Exception:
            struct_found = None
        if struct_found:
            body = struct_found["body_file_off"]
            res.update(
                {
                    "verdict": "infected",
                    "error": None,
                    "variant": "structural-unknown",
                    "variant_key": "struct",
                    "body_file_off": hex(body),
                    "body_len": hex(struct_found["inf_end"] - body),
                    "body_enc_len": hex(struct_found["inf_end"] - body),
                }
            )
        return res
    res["verdict"] = "suspect"
    errors = []
    hits.sort()
    for hit, kind in hits:
        _period, _ops, label = VARIANTS[kind]
        try:
            v = _verify_candidate(data, hit, kind)
        except Exception as e:
            errors.append("body 0x%x (%s): %s" % (hit, kind, e))
            continue
        if not v:
            errors.append("body 0x%x (%s): header/payload khong hop le" % (hit, kind))
            continue
        res.update(
            {
                "verdict": "infected",
                "error": None,
                "variant": label,
                "variant_key": kind,
                "body_file_off": hex(hit),
                "body_len": hex(v["total_int"]),
                "body_enc_len": hex(v["enc_len"]),
                "layer1_sha256": v["layer1_sha256"],
                "header": v["header"],
                "key32": v["key32"],
                "payload32": v["payload32"],
                "payload64": v["payload64"],
                "_dec": v["dec"],
                "_blob1": v["blob1"],
                "_blob2": v["blob2"],
            }
        )
        return res
    res["error"] = (
        errors[0] if errors else "co chu ky nhung khong xac minh duoc payload"
    )
    return res


COOKIE_MAGIC = struct.pack("<I", 3141592654)


class PEView:
    def __init__(self, data):
        self.data = data
        self.pe = pe_sections(data)
        lf = self.pe["lfanew"]
        self.opt = lf + 24
        self.magic = struct.unpack_from("<H", data, self.opt)[0]
        self.is64 = self.magic == 523
        self.image_base = (
            struct.unpack_from("<Q", data, self.opt + 24)[0]
            if self.is64
            else struct.unpack_from("<I", data, self.opt + 28)[0]
        )
        self.ep = struct.unpack_from("<I", data, self.opt + 16)[0]
        dd = self.opt + (112 if self.is64 else 96)
        self.tls_rva, self.tls_sz = struct.unpack_from("<II", data, dd + 9 * 8)
        self.sections = self.pe["sections"]
        self.md = Cs(CS_ARCH_X86, CS_MODE_64 if self.is64 else CS_MODE_32)

    def sec_of(self, rva):
        for s in self.sections:
            if s["va"] <= rva < s["va"] + max(s["rsize"], 1):
                return s
        return None

    def rva2fo(self, rva):
        s = self.sec_of(rva)
        if not s:
            return None
        fo = s["raw"] + (rva - s["va"])
        if 0 <= fo < len(self.data):
            return fo
        return None

    def is_exec_rva(self, rva):
        s = self.sec_of(rva)
        return bool(s and s["chars"] & 536870912)

    def disasm_one(self, rva):
        fo = self.rva2fo(rva)
        if fo is None or fo >= len(self.data):
            return None
        insns = list(self.md.disasm(self.data[fo : fo + 15], rva, count=1))
        if not insns:
            return None
        ins = insns[0]
        if ins.address != rva or ins.size <= 0:
            return None
        return ins

    def tls_callbacks(self):
        if not self.tls_rva:
            return []
        fo = self.rva2fo(self.tls_rva)
        if fo is None:
            return []
        fmt = "<QQQQII" if self.is64 else "<IIIIII"
        try:
            vals = struct.unpack_from(fmt, self.data, fo)
        except Exception:
            return []
        cb_va = vals[3]
        cb_rva = cb_va - (self.image_base if cb_va >= self.image_base else 0)
        cfo = self.rva2fo(cb_rva)
        if cfo is None:
            return []
        out = []
        sz = 8 if self.is64 else 4
        fmtp = "<Q" if self.is64 else "<I"
        for i in range(16):
            try:
                v = struct.unpack_from(fmtp, self.data, cfo + i * sz)[0]
            except Exception:
                break
            if not v:
                break
            out.append(v - self.image_base)
        return out


def _target_of_jmp(ins):
    try:
        return int(ins.op_str, 16)
    except Exception:
        return None


def trace_loader(pe, start_rva, max_insns=4000):
    work = [start_rva]
    seen = set()
    covered = []
    insns: list[Any] = []
    while work and len(insns) < max_insns:
        cur = work.pop()
        while True:
            if cur in seen:
                break
            fo = pe.rva2fo(cur)
            if fo is not None and pe.data[fo : fo + 8] == b"\x00" * 8:
                break
            ins = pe.disasm_one(cur)
            if ins is None:
                return None
            seen.add(cur)
            covered.append((cur, ins.size))
            insns.append(ins)
            m = ins.mnemonic
            if m in ("ret", "retf", "iret", "iretq", "int3", "hlt", "ud2"):
                break
            if m == "jmp":
                if ins.op_str.startswith("0x"):
                    t = _target_of_jmp(ins)
                    if t is not None:
                        work.append(t)
                break
            if m.startswith("j") and m != "jmp" and ins.op_str.startswith("0x"):
                t = _target_of_jmp(ins)
                if t is not None:
                    work.append(t)
                cur = ins.address + ins.size
                continue
            if m == "call":
                cur = ins.address + ins.size
                continue
            cur = ins.address + ins.size
            if len(insns) >= max_insns:
                break
    if not insns:
        return None
    has_ep_imm = False
    has_call_reg = False
    for ins in insns:
        if ins.mnemonic in ("add", "sub") and (
            "0x61938" in ins.op_str or "0xbc9c4" in ins.op_str
        ):
            has_ep_imm = True
        if (
            ins.mnemonic == "call"
            and (not ins.op_str.startswith("0x"))
            and ("[" not in ins.op_str)
        ):
            has_call_reg = True
    if not (has_ep_imm and has_call_reg):
        return None
    total = sum((sz for _, sz in covered))
    if total > 16384:
        return None
    return {"start": start_rva, "covered": covered, "insns": insns}


def linear_calls(pe, start_rva, max_bytes=128):
    out = []
    cur = start_rva
    end = start_rva + max_bytes
    while cur < end:
        ins = pe.disasm_one(cur)
        if ins is None:
            break
        if ins.mnemonic == "call" and ins.op_str.startswith("0x"):
            try:
                out.append((ins.address, int(ins.op_str, 16)))
            except Exception:
                pass
        if ins.mnemonic in ("ret", "retf", "jmp"):
            break
        cur = ins.address + ins.size
    return out


def block_range(pe, start_rva, max_bytes=96):
    cur = start_rva
    end = start_rva + max_bytes
    last = start_rva
    while cur < end:
        ins = pe.disasm_one(cur)
        if ins is None:
            return start_rva, last
        last = ins.address + ins.size
        if ins.mnemonic in ("ret", "retf", "jmp", "int3"):
            break
        if ins.mnemonic.startswith("j") and ins.mnemonic != "jmp":
            break
        cur = ins.address + ins.size
    return start_rva, last


def find_cookie_func(pe):
    for s in pe.sections:
        if not s["chars"] & 536870912 or not s["rsize"]:
            continue
        raw = pe.data[s["raw"] : s["raw"] + s["rsize"]]
        pos = raw.find(COOKIE_MAGIC)
        while pos >= 0:
            rva = s["va"] + pos
            fo = pe.rva2fo(rva)
            if fo is not None:
                win = pe.data[max(0, fo - 64) : fo]
                idx = win.rfind(b"U\x8b\xec")
                if idx >= 0:
                    cand_rva = rva - (len(win) - idx)
                    return cand_rva
            pos = raw.find(COOKIE_MAGIC, pos + 1)
    return None


def find_loader_entry(pe):
    candidates = []
    ep = pe.ep
    ep_ins = pe.disasm_one(ep)
    if (
        ep_ins is not None
        and ep_ins.mnemonic == "jmp"
        and ep_ins.op_str.startswith("0x")
    ):
        try:
            candidates.append((ep, int(ep_ins.op_str, 16), "ep_jmp"))
        except Exception:
            pass
    for site, tgt in linear_calls(pe, ep, 128):
        candidates.append((site, tgt, "ep_call"))
    for cb in pe.tls_callbacks():
        if not pe.is_exec_rva(cb):
            continue
        for site, tgt in linear_calls(pe, cb, 64):
            candidates.append((site, tgt, "tls_call"))
        candidates.append((cb, cb, "tls_self"))
    for site, tgt, kind in candidates:
        if not pe.is_exec_rva(tgt):
            continue
        tr = trace_loader(pe, tgt)
        if tr:
            return {
                "loader_start": tgt,
                "trace": tr,
                "hook_site": site,
                "hook_kind": kind,
                "trampoline": [],
            }
        inner = linear_calls(pe, tgt, 48)
        for _isite, itgt in inner:
            tr2 = trace_loader(pe, itgt)
            if tr2:
                trange = block_range(pe, tgt, 48)
                return {
                    "loader_start": itgt,
                    "trace": tr2,
                    "hook_site": site,
                    "hook_kind": kind,
                    "trampoline": [trange],
                }
    return None


def _merge_ranges(runs):
    runs = sorted(runs)
    merged: list[tuple[int, int]] = []
    for a, b in runs:
        if merged and a <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], b))
        else:
            merged.append((a, b))
    return merged


def _find_cave_block_at(pe, ts, src_rva):
    src_fo = ts["raw"] + (src_rva - ts["va"])
    lo = max(ts["raw"], src_fo - 24)
    cands = []
    if src_fo > ts["raw"] and pe.data[src_fo - 1] in (204, 195):
        cands.append(src_fo)
    for pos in range(src_fo - 1, lo - 1, -1):
        if pos > ts["raw"] and pe.data[pos - 1] in (204, 195):
            cands.append(pos)
    seen = set()
    for start_fo in cands:
        if start_fo in seen or start_fo > src_fo or src_fo - start_fo > 20:
            continue
        seen.add(start_fo)
        if start_fo > ts["raw"] and pe.data[start_fo - 1] not in (204, 195):
            continue
        cur = ts["va"] + (start_fo - ts["raw"])
        seen_src = False
        end_rva = None
        bad = False
        for _ in range(10):
            ins = pe.disasm_one(cur)
            if ins is None:
                bad = True
                break
            if ins.address == src_rva:
                seen_src = True
            end_rva = ins.address + ins.size
            if ins.mnemonic in ("ret", "retf", "jmp", "int3"):
                break
            if ins.mnemonic.startswith("j") and ins.mnemonic != "jmp":
                break
            cur = ins.address + ins.size
        if not bad and seen_src and end_rva is not None:
            return ts["va"] + (start_fo - ts["raw"]), end_rva
    return None


def _fill_for_range(data, fo_start, fo_end, sec_raw, sec_raw_end):
    before = data[max(sec_raw, fo_start - 8) : fo_start]
    after = data[fo_end : min(sec_raw_end, fo_end + 8)]
    if (
        before
        and after
        and all(b == before[-1] for b in before[-4:])
        and before[-1] == after[0]
    ):
        return before[-1]
    if after and all(b == 204 for b in after[:4]):
        return 204
    if before and before[-1] == 204:
        return 204
    if after and after[0] == 204:
        return 204
    if before and before[-1] == 0 and after and (after[0] == 0):
        return 0
    return 204


def _align_up(v, a):
    return v + a - 1 & ~(a - 1)


def _pe_checksum(data, checksum_off):
    b = bytearray(data)
    b[checksum_off : checksum_off + 4] = b"\x00\x00\x00\x00"
    if len(b) & 1:
        b.append(0)
    s = 0
    for i in range(0, len(b), 2):
        s += b[i] | b[i + 1] << 8
        s = (s & 65535) + (s >> 16)
    s = (s & 65535) + (s >> 16)
    return s + len(b) & 4294967295


def _restore_section_and_cut(out, pe, r, info):
    lf = pe.pe["lfanew"]
    opt = lf + 24
    nsec = struct.unpack_from("<H", out, lf + 6)[0]
    opt_size = struct.unpack_from("<H", out, lf + 20)[0]
    if nsec < 1:
        raise ValueError("PE khong co section")
    sec = pe.sections[-1]
    bo = int(r["body_file_off"], 16)
    file_align = struct.unpack_from("<I", out, opt + 36)[0] or 512
    old_raw_off = bo - file_align
    sec_raw = sec["raw"]
    if not sec_raw < old_raw_off < sec_raw + sec["rsize"]:
        raise ValueError("body khong nam trong section cuoi")
    old_raw = old_raw_off - sec_raw
    if old_raw <= 0 or old_raw % file_align:
        raise ValueError("SizeOfRawData goc khong hop le: %#x" % old_raw)
    inf_end = sec_raw + sec["rsize"]
    if inf_end > len(out) or inf_end <= old_raw_off:
        raise ValueError("vung infection vuot file")
    removed = inf_end - old_raw_off
    sh = opt + opt_size + (nsec - 1) * 40
    cur_name = bytes(out[sh : sh + 8])
    if cur_name.startswith(b"UPX1"):
        if len(cur_name) > 5 and cur_name[5:6] == b"c":
            orig_name = b".reloc\x00\x00"
        else:
            orig_name = b".rsrc\x00\x00\x00"
    else:
        orig_name = cur_name
        if cur_name.startswith(b".rsrc"):
            is64_dir = struct.unpack_from("<H", out, opt)[0] == 0x20B
            dd_dir = opt + (112 if is64_dir else 96)
            rel_rva, _rel_sz = struct.unpack_from("<II", out, dd_dir + 5 * 8)
            if rel_rva and sec["va"] <= rel_rva < sec["va"] + max(
                sec["vsize"], old_raw
            ):
                orig_name = b".reloc\x00\x00"
    out[sh : sh + 8] = orig_name
    out[sh + 8 : sh + 12] = struct.pack("<I", old_raw)
    out[sh + 16 : sh + 20] = struct.pack("<I", old_raw)
    if orig_name.startswith(b".reloc"):
        chars = 1107296320
    elif orig_name.startswith(b".rsrc"):
        chars = 1073741888
    else:
        chars = struct.unpack_from("<I", out, sh + 36)[0]
    out[sh + 36 : sh + 40] = struct.pack("<I", chars)
    sec_align = struct.unpack_from("<I", out, opt + 32)[0] or 4096
    size_of_image = _align_up(sec["va"] + old_raw, sec_align)
    struct.pack_into("<I", out, opt + 56, size_of_image)
    is64 = struct.unpack_from("<H", out, opt)[0] == 523
    dd = opt + (112 if is64 else 96)
    sec_dir_off, sec_dir_sz = struct.unpack_from("<II", out, dd + 4 * 8)
    if sec_dir_off and sec_dir_sz:
        if sec_dir_off >= inf_end and sec_dir_off + sec_dir_sz <= len(out):
            struct.pack_into("<I", out, dd + 4 * 8, sec_dir_off - removed)
        elif sec_dir_off + sec_dir_sz <= old_raw_off:
            pass
        else:
            struct.pack_into("<II", out, dd + 4 * 8, 0, 0)
    new_out = bytearray(out[:old_raw_off])
    new_out.extend(out[inf_end:])
    cksum_off = opt + 64
    if struct.unpack_from("<I", new_out, cksum_off)[0] != 0:
        struct.pack_into("<I", new_out, cksum_off, _pe_checksum(new_out, cksum_off))
    info.update(
        {
            "section_cu": orig_name.rstrip(b"\x00").decode("latin1"),
            "old_raw_size": hex(old_raw),
            "cat_bo_byte": removed,
            "file_off_cat": [hex(old_raw_off), hex(inf_end)],
            "size_of_image_moi": hex(size_of_image),
            "file_size_sau": len(new_out),
            "overlay_con_lai": max(0, len(new_out) - (sec_raw + old_raw)),
        }
    )
    return new_out


def khu_file_bytes(data):
    r = phan_tich(data)
    if r["verdict"] != "infected":
        raise ValueError("khong phai file nhiem MTB/Expiros: %s" % r["verdict"])
    pe = PEView(data)
    found = find_loader_entry(pe)
    if not found:
        raise ValueError(
            "khong tim thay loader/hook de khu (variant %s)" % r.get("variant")
        )
    out = bytearray(data)
    info = {
        "variant": r.get("variant"),
        "body_file_off": r.get("body_file_off"),
        "body_len": r.get("body_len"),
        "loader_start": hex(found["loader_start"]),
        "hook_site": hex(found["hook_site"]),
        "hook_kind": found["hook_kind"],
        "da_xoa_body": 0,
        "da_xoa_loader_byte": 0,
        "da_sua_hook": False,
        "cookie_func": None,
    }
    bo = int(r["body_file_off"], 16)
    el = int(r["body_enc_len"], 16)
    if bo < 0 or bo + el > len(out) or el <= 0:
        raise ValueError("vung body khong hop le")
    out[bo : bo + el] = b"\x00" * el
    info["da_xoa_body"] = el
    runs = []
    for rva, sz in found["trace"]["covered"]:
        fo = pe.rva2fo(rva)
        if fo is None:
            raise ValueError("loader rva khong map duoc: %#x" % rva)
        runs.append((fo, fo + sz))
    for a, b in found["trampoline"]:
        fo_a = pe.rva2fo(a)
        fo_b = pe.rva2fo(b - 1)
        if fo_a is None or fo_b is None:
            raise ValueError("trampoline khong map duoc")
        runs.append((fo_a, fo_b + 1))
    runs = _merge_ranges(runs)
    text_secs = [
        s
        for s in pe.sections
        if s["chars"] & 536870912 and s["rsize"] and (s["name"] in (".text", "CODE"))
    ]
    changed = True
    extra_blocks = []
    hook_fo = pe.rva2fo(found["hook_site"])
    while changed:
        changed = False
        wiped_rvas = set()
        for a, b in runs:
            for s in pe.sections:
                if s["raw"] <= a < s["raw"] + max(s["rsize"], 1):
                    for x in range(a, b):
                        wiped_rvas.add(s["va"] + (x - s["raw"]))
                    break
        for ts in text_secs:
            raw = out[ts["raw"] : ts["raw"] + ts["rsize"]]
            for i in range(len(raw) - 5):
                if raw[i] not in (232, 233):
                    continue
                rel = struct.unpack_from("<i", raw, i + 1)[0]
                tgt_rva = ts["va"] + i + 5 + rel & 4294967295
                if tgt_rva not in wiped_rvas:
                    continue
                src_rva = ts["va"] + i
                src_fo = ts["raw"] + i
                if any((a <= src_fo < b for a, b in runs)):
                    continue
                blk = _find_cave_block_at(pe, ts, src_rva)
                if blk is None:
                    continue
                bstart_rva, bend_rva = blk
                fa = pe.rva2fo(bstart_rva)
                fb = pe.rva2fo(bend_rva - 1)
                if fa is None or fb is None:
                    continue
                if hook_fo is not None and fa <= hook_fo < fb:
                    continue
                if any(a <= fa < b for a, b in runs):
                    continue
                runs = _merge_ranges([*runs, (fa, fb + 1)])
                extra_blocks.append((hex(bstart_rva), hex(bend_rva)))
                changed = True
                break
            if changed:
                break
    if extra_blocks:
        info["cave_phu"] = extra_blocks
    for a, b in runs:
        sec = None
        for s in pe.sections:
            if s["raw"] <= a < s["raw"] + max(s["rsize"], 1) and s["raw"] <= a < b <= s[
                "raw"
            ] + len(data):
                sec = s
                break
        sec_raw = sec["raw"] if sec else 0
        sec_raw_end = sec["raw"] + sec["rsize"] if sec else len(data)
        fill = _fill_for_range(data, a, b, sec_raw, sec_raw_end)
        out[a:b] = bytes([fill]) * (b - a)
        info["da_xoa_loader_byte"] += b - a
    site = found["hook_site"]
    fo_site = pe.rva2fo(site)
    if fo_site is None or fo_site + 5 > len(out):
        raise ValueError("hook site khong hop le: %#x" % site)
    cookie = find_cookie_func(pe)
    if found["hook_kind"] == "ep_jmp":
        if data[fo_site] != 233:
            raise ValueError("hook site khong phai jmp rel32: %#x" % site)
        out[fo_site : fo_site + 5] = b"\x90" * 5
        info["da_sua_hook"] = True
    elif found["hook_kind"] == "ep_call" and cookie is not None:
        if data[fo_site] != 232:
            raise ValueError("hook site khong phai call rel32: %#x" % site)
        rel = cookie - (site + 5)
        out[fo_site + 1 : fo_site + 5] = struct.pack("<i", rel)
        info["cookie_func"] = hex(cookie)
        info["da_sua_hook"] = True
    else:
        if data[fo_site] != 232:
            raise ValueError("hook site khong phai call rel32: %#x" % site)
        out[fo_site : fo_site + 5] = b"\x90" * 5
        info["da_sua_hook"] = True
    out = _restore_section_and_cut(out, pe, r, info)
    rr = phan_tich(bytes(out))
    if rr["verdict"] != "clean":
        raise ValueError(
            "sau khi khu van con %s: %s"
            % (rr["verdict"], rr.get("variant") or rr.get("error"))
        )
    info["sha256_truoc"] = sha256(data)
    info["sha256_sau"] = sha256(bytes(out))
    return bytes(out), info


def list_all_drives():
    k32 = ctypes.windll.kernel32
    mask = k32.GetLogicalDrives()
    out = []
    for i in range(26):
        if not mask & 1 << i:
            continue
        root = "%s:\\" % chr(ord("A") + i)
        try:
            if k32.GetDriveTypeW(root) not in (2, 3):
                continue
            if not os.path.exists(root):
                continue
        except Exception:
            continue
        out.append(root)
    return out


def is_reparse_point(path):
    try:
        st = os.lstat(path)
        attrs = getattr(st, "st_file_attributes", 0)
        return bool(attrs & 1024)
    except Exception:
        return True


def pick_quarantine_dir() -> tuple[str, bool]:
    k32 = ctypes.windll.kernel32
    mask = k32.GetLogicalDrives()
    for i in range(26):
        if not mask & (1 << i):
            continue
        letter = chr(ord("A") + i)
        if letter.upper() == "C":
            continue
        root = "%s:\\" % letter
        try:
            if k32.GetDriveTypeW(root) not in (2, 3):
                continue
            if not os.path.exists(root):
                continue
            qdir = os.path.join(root, "MTB_Quarantine")
            os.makedirs(qdir, exist_ok=True)
            probe = os.path.join(qdir, ".write_test")
            with open(probe, "wb") as f:
                f.write(b"x")
            try:
                os.remove(probe)
            except OSError:
                pass
            return qdir, True
        except Exception:
            continue
    qdir = "C:\\MTB_Quarantine"
    try:
        os.makedirs(qdir, exist_ok=True)
    except Exception:
        pass
    return qdir, False


def save_quarantine(qdir: str, src_path: str, data: bytes) -> str:
    base = os.path.basename(src_path)
    n = 0
    while True:
        suffix = ".infected" if n == 0 else ".%d.infected" % n
        cand = os.path.join(qdir, base + suffix)
        if not os.path.exists(cand):
            with open(cand, "xb") as f:
                f.write(data)
                f.flush()
                os.fsync(f.fileno())
            return cand
        n += 1


def iter_files(roots, exts):
    seen = set()
    for root in roots:
        if os.path.isfile(root):
            if os.path.splitext(root)[1].lower() in exts:
                yield root
            continue
        for dp, dns, fns in os.walk(
            root, topdown=True, followlinks=False, onerror=lambda e: None
        ):
            dns[:] = [
                d
                for d in dns
                if d.lower() not in SKIP_DIR_NAMES
                and (not is_reparse_point(os.path.join(dp, d)))
            ]
            for n in sorted(fns):
                ln = n.lower()
                if ln.endswith(SKIP_SUFFIXES):
                    continue
                if os.path.splitext(ln)[1] not in exts:
                    continue
                p = os.path.join(dp, n)
                try:
                    rp = os.path.realpath(p)
                except Exception:
                    rp = p
                if rp in seen:
                    continue
                seen.add(rp)
                yield p


def write_atomic(path, content):
    tmp = path + ".khu_mtb_tmp"
    orig_mode = None
    try:
        orig_mode = stat.S_IMODE(os.stat(path).st_mode)
    except Exception:
        pass
    with open(tmp, "wb") as f:
        f.write(content)
        f.flush()
        os.fsync(f.fileno())
    try:
        os.replace(tmp, path)
    except PermissionError:
        try:
            os.chmod(path, stat.S_IWRITE)
        except Exception:
            pass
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


def reconfigure_output() -> None:
    for stream in (sys.stdout, sys.stderr):
        if isinstance(stream, io.TextIOWrapper):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass


def _classify_rescue(info: dict[str, Any]) -> tuple[str, str]:
    overlay = int(info.get("overlay_con_lai") or 0)
    removed = int(info.get("cat_bo_byte") or 0)
    if overlay == 0:
        return "CO", "da khu thanh cong, khong co overlay bi ghi de"
    return (
        "KHONG",
        "da khu cau truc virus nhung overlay bi ghi de %d byte (con lai %d byte), khong the khoi phuc tu file nhiem"
        % (removed, overlay),
    )


def main():
    reconfigure_output()
    argv = sys.argv[1:]
    if len(argv) > 1:
        print(
            "Dung: python %s [folder_hoac_file]" % os.path.basename(sys.argv[0]),
            file=sys.stderr,
        )
        return 2
    if argv and not os.path.exists(argv[0]):
        print("[!] Duong dan khong ton tai: %s" % argv[0], file=sys.stderr)
        return 2
    roots = [argv[0]] if argv else list_all_drives()
    if not roots:
        print("[!] Khong tim thay o dia nao de quet.", file=sys.stderr)
        return 2
    max_bytes = MAX_FILE_MB * 1024 * 1024
    quarantine_dir, outside_c = pick_quarantine_dir()
    if outside_c:
        print("[i] Copy file nhiem ra: %s" % quarantine_dir)
    else:
        print(
            "[!] Khong tim thay o ngoai C; dung tam thu muc: %s" % quarantine_dir,
            flush=True,
        )
    report_path = os.path.join(
        quarantine_dir, "rescue_report_%s.txt" % time.strftime("%Y%m%d_%H%M%S")
    )
    try:
        with open(report_path, "w", encoding="utf-8") as rf:
            rf.write("MTB/Expiros rescue report\n")
            rf.write("Thoi gian: %s\n" % time.strftime("%Y-%m-%d %H:%M:%S"))
            rf.write("Pham vi quet: %s\n\n" % ", ".join(roots))
    except Exception as e:
        print("[!] Khong tao duoc bao cao txt: %s" % e, file=sys.stderr, flush=True)
    print("[i] Bao cao txt: %s" % report_path)

    def report_line(msg: str) -> None:
        print(msg, flush=True)
        try:
            with open(report_path, "a", encoding="utf-8") as rf:
                rf.write(msg + "\n")
        except Exception as e:
            print("[!] Khong ghi duoc bao cao: %s" % e, file=sys.stderr, flush=True)

    print("[i] Quet: %s" % ", ".join(roots))
    print(
        "[i] Duoi file: %s | khong backup, ghi de truc tiep file nhiem"
        % ",".join(DEFAULT_EXTS),
        flush=True,
    )
    n_seen = n_read = n_inf = n_clean = n_suspect = n_skip_big = n_err = 0
    n_run_ok = n_run_no = 0
    t0 = time.time()
    for p in iter_files(roots, DEFAULT_EXTS):
        n_seen += 1
        if n_seen % 1000 == 0:
            print(
                "[i] da gap %d file, doc %d, nhiem %d, da khu %d, loi %d (%.0fs)"
                % (n_seen, n_read, n_inf, n_clean, n_err, time.time() - t0),
                flush=True,
            )
        try:
            size = os.path.getsize(p)
        except OSError as e:
            print("[!] khong doc size: %s (%s)" % (p, e), flush=True)
            continue
        if max_bytes and size > max_bytes:
            n_skip_big += 1
            continue
        try:
            with open(p, "rb") as f:
                data = f.read()
            n_read += 1
        except Exception as e:
            print("[!] khong doc duoc: %s (%s)" % (p, e), flush=True)
            continue
        try:
            r = phan_tich(data)
        except Exception as e:
            print("[!] loi phan tich: %s (%s)" % (p, e), flush=True)
            n_err += 1
            continue
        verdict = r.get("verdict")
        if verdict == "suspect":
            n_suspect += 1
            print("[?] SUSPECT: %s | %s" % (p, r.get("error") or ""), flush=True)
            continue
        if verdict != "infected":
            continue
        n_inf += 1
        sha = sha256(data)
        try:
            qpath = save_quarantine(quarantine_dir, p, data)
        except Exception as e:
            n_err += 1
            report_line(
                "[THAT BAI] %s | co_the_chay=KHONG | ly_do=khong copy duoc file nhiem vao quarantine: %s | variant=%s | sha_truoc=%s"
                % (p, e, r.get("variant"), sha)
            )
            continue
        try:
            clean, info = khu_file_bytes(data)
            if phan_tich(clean).get("verdict") != "clean":
                raise ValueError("ket qua khu khong sach")
            expected_sha = sha256(clean)
            write_atomic(p, clean)
            with open(p, "rb") as f:
                after = f.read()
            if phan_tich(after).get("verdict") != "clean":
                raise ValueError("file sau khi ghi van con infection")
            if sha256(after) != expected_sha:
                raise ValueError("byte sau khi ghi khong khop")
            n_clean += 1
            co_the_chay, ly_do = _classify_rescue(info)
            if co_the_chay == "CO":
                n_run_ok += 1
            else:
                n_run_no += 1
            report_line(
                "[THANH CONG] %s | co_the_chay=%s | ly_do=%s | variant=%s | quarantine=%s | sha_sau=%s | size_sau=%d"
                % (
                    p,
                    co_the_chay,
                    ly_do,
                    r.get("variant"),
                    qpath,
                    expected_sha,
                    len(clean),
                )
            )
        except Exception as e:
            n_err += 1
            report_line(
                "[THAT BAI] %s | co_the_chay=KHONG | ly_do=%s | variant=%s | quarantine=%s | sha_truoc=%s"
                % (p, e, r.get("variant"), qpath, sha)
            )
    n_saved = n_clean
    n_failed = n_inf - n_clean
    report_line(
        "\n[=] XONG sau %.1fs: gap=%d doc=%d nhiem=%d thanh_cong=%d that_bai=%d co_the_chay_CO=%d co_the_chay_KHONG=%d suspect=%d bo_qua_lon=%d loi=%d"
        % (
            time.time() - t0,
            n_seen,
            n_read,
            n_inf,
            n_saved,
            n_failed,
            n_run_ok,
            n_run_no,
            n_suspect,
            n_skip_big,
            n_err,
        )
    )
    print("[i] Bao cao txt: %s" % report_path, flush=True)
    return 0 if n_err == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
