import concurrent.futures
import ctypes
import hashlib
import io
import itertools
import multiprocessing
import os
import re
import stat
import struct
import subprocess
import sys
import time
from collections import deque
from typing import Any

from capstone import CS_ARCH_X86, CS_MODE_32, CS_MODE_64, Cs
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG

APP_VERSION = "1.1.7"
MAX_FILE_MB = 512
DEFAULT_EXTS = (".exe", ".dll", ".scr", ".ocx", ".cpl")
SKIP_SUFFIXES = (".infected", ".nhiem", ".khu_tmp", ".khu_mtb_tmp")
IO_REPARSE_TAG_APPEXECLINK = 0x8000001B
FSCTL_GET_REPARSE_POINT = 0x000900A8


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
    "38": (
        38,
        [
            (0, 2, 14748),
            (2, 1, 11),
            (3, 2, 15140),
            (5, 4, 2437289260),
            (9, 4, 2955642676),
            (13, 2, 47869),
            (15, 4, 127031222),
            (19, 2, 18764),
            (21, 1, 17),
            (22, 2, 43568),
            (24, 4, 916403971),
            (28, 4, 4143793123),
            (32, 2, 57055),
            (34, 4, 3274447068),
        ],
        "38-byte (E)",
    ),
    "21f": (
        21,
        [
            (0, 1, 232),
            (1, 1, 43),
            (2, 1, 202),
            (3, 4, 2277290168),
            (7, 2, 17280),
            (9, 4, 2073810675),
            (13, 4, 800630788),
            (17, 4, 1765472124),
        ],
        "21-byte (F)",
    ),
    "36": (
        36,
        [
            (0, 1, 159),
            (1, 4, 3339216149),
            (5, 4, 1243393707),
            (9, 2, 50870),
            (11, 2, 3395),
            (13, 2, 37978),
            (15, 1, 209),
            (16, 1, 164),
            (17, 4, 2269797121),
            (21, 1, 35),
            (22, 2, 29519),
            (24, 2, 20506),
            (26, 2, 4427),
            (28, 2, 5367),
            (30, 2, 58819),
            (32, 4, 4138316109),
        ],
        "36-byte",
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


def _canon_reg(name):
    n = name.lower()
    alias = {
        "rax": "rax",
        "eax": "rax",
        "ax": "rax",
        "al": "rax",
        "ah": "rax",
        "rbx": "rbx",
        "ebx": "rbx",
        "bx": "rbx",
        "bl": "rbx",
        "bh": "rbx",
        "rcx": "rcx",
        "ecx": "rcx",
        "cx": "rcx",
        "cl": "rcx",
        "ch": "rcx",
        "rdx": "rdx",
        "edx": "rdx",
        "dx": "rdx",
        "dl": "rdx",
        "dh": "rdx",
        "rsi": "rsi",
        "esi": "rsi",
        "si": "rsi",
        "sil": "rsi",
        "rdi": "rdi",
        "edi": "rdi",
        "di": "rdi",
        "dil": "rdi",
        "rbp": "rbp",
        "ebp": "rbp",
        "bp": "rbp",
        "bpl": "rbp",
        "rsp": "rsp",
        "esp": "rsp",
        "sp": "rsp",
        "spl": "rsp",
    }
    if n in alias:
        return alias[n]
    m = re.match("^(r\\d+)(d|w|b)?$", n)
    if m:
        return m.group(1)
    return None


def _reg_width(name):
    n = name.lower()
    if n in (
        "al",
        "ah",
        "bl",
        "bh",
        "cl",
        "ch",
        "dl",
        "dh",
        "sil",
        "dil",
        "bpl",
        "spl",
    ) or re.match("^r\\d+b$", n):
        return 1
    if n in ("ax", "bx", "cx", "dx", "si", "di", "bp", "sp") or re.match("^r\\d+w$", n):
        return 2
    if n.startswith("e") or re.match("^r\\d+d$", n):
        return 4
    if re.match("^r\\d+$", n):
        return 8
    return None


def _extract_cipher_ops(pe, found):
    records: list[tuple[str, int, int, int]] = []
    state: dict[str, tuple[Any, ...]] = {}
    volatile = {"rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11"}
    md = Cs(CS_ARCH_X86, CS_MODE_64 if pe.is64 else CS_MODE_32)
    md.detail = True
    try:
        for ins0 in found["trace"]["insns"]:
            dis = list(md.disasm(ins0.bytes, ins0.address, count=1))
            if not dis:
                continue
            ins = dis[0]
            mn = ins.mnemonic
            ops = ins.operands
            if mn == "call":
                for r in list(state):
                    if r in volatile:
                        state.pop(r, None)
                continue
            if mn in (
                "ret",
                "retf",
                "nop",
                "push",
                "pop",
                "cmp",
                "test",
                "int3",
                "hlt",
                "jmp",
                "je",
                "jne",
                "jb",
                "ja",
                "jbe",
                "jae",
                "jl",
                "jg",
                "jle",
                "jge",
                "js",
                "jns",
            ) or mn.startswith("j"):
                continue
            if len(ops) == 2 and mn == "mov" and (ops[0].type == X86_OP_REG):
                c = _canon_reg(md.reg_name(ops[0].reg))
                if not c:
                    continue
                src = ops[1]
                if src.type == X86_OP_MEM:
                    base = md.reg_name(src.mem.base) if src.mem.base else "rip"
                    cb = _canon_reg(base)
                    if base in ("rsp", "rbp", "rip") or cb in ("rsp", "rbp"):
                        state.pop(c, None)
                    else:
                        cb_key: str = cb if isinstance(cb, str) else str(base)
                        st = state.get(cb_key)
                        if not st or st[0] != "ptr":
                            st = ("ptr", 0)
                            state[cb_key] = st
                        state[c] = ("val", cb_key, st[1] + src.mem.disp, src.size)
                elif src.type == X86_OP_REG:
                    cs = _canon_reg(md.reg_name(src.reg))
                    if cs and cs in state:
                        state[c] = state[cs]
                    else:
                        state[c] = ("ptr", 0)
                else:
                    state.pop(c, None)
            elif len(ops) == 2 and mn == "mov" and ops[0].type == X86_OP_MEM:
                base = md.reg_name(ops[0].mem.base) if ops[0].mem.base else "rip"
                cb = _canon_reg(base)
                if cb in ("rsp", "rbp") or base in ("rsp", "rbp", "rip") or cb is None:
                    continue
                st = state.get(cb)
                if not st or st[0] != "ptr":
                    state[cb] = ("ptr", 0)
            elif (
                len(ops) == 2
                and mn == "lea"
                and (ops[0].type == X86_OP_REG)
                and (ops[1].type == X86_OP_MEM)
            ):
                c = _canon_reg(md.reg_name(ops[0].reg))
                if not c:
                    continue
                base = md.reg_name(ops[1].mem.base) if ops[1].mem.base else "rip"
                cb = _canon_reg(base)
                if cb in ("rsp", "rbp"):
                    state.pop(c, None)
                    continue
                if base == "rip" or not cb:
                    off = 0
                elif state.get(cb) and state[cb][0] == "ptr":
                    off = state[cb][1] + ops[1].mem.disp
                else:
                    off = 0
                state[c] = ("ptr", off)
            elif len(ops) == 2 and mn in ("add", "sub"):
                sign = 1 if mn == "add" else -1
                dst, src = ops
                if src.type != X86_OP_IMM:
                    continue
                imm = int(src.imm) & (1 << 64) - 1
                if dst.type == X86_OP_REG:
                    c = _canon_reg(md.reg_name(dst.reg))
                    if not c:
                        continue
                    st = state.get(c)
                    if st and st[0] == "val":
                        w = int(st[3])
                        mask = (1 << 8 * w) - 1
                        records.append(("", int(st[2]), w, sign * imm & mask))
                    elif st and st[0] == "ptr":
                        state[c] = ("ptr", st[1] + sign * imm)
                    else:
                        state[c] = ("ptr", 0)
                elif dst.type == X86_OP_MEM:
                    base = md.reg_name(dst.mem.base) if dst.mem.base else "rip"
                    cb = _canon_reg(base)
                    if (
                        base in ("rsp", "rbp", "rip")
                        or cb in ("rsp", "rbp")
                        or cb is None
                    ):
                        continue
                    st = state.get(cb)
                    if not st or st[0] != "ptr":
                        st = ("ptr", 0)
                        state[cb] = st
                    pos = st[1] + dst.mem.disp
                    w = int(dst.size)
                    if w in (1, 2, 4):
                        mask = (1 << 8 * w) - 1
                        records.append(("", int(pos), w, sign * imm & mask))
            elif (
                mn == "xor"
                and len(ops) == 2
                and (ops[0].type == X86_OP_REG)
                and (ops[1].type == X86_OP_REG)
            ):
                c = _canon_reg(md.reg_name(ops[0].reg))
                if c:
                    state.pop(c, None)
    except Exception:
        return None
    merged: dict[tuple[int, int], int] = {}
    for _base, pos, w, delta in records:
        if pos < 0 or w not in (1, 2, 4):
            return None
        key = (pos, w)
        if key in merged and merged[key] != delta:
            return None
        merged[key] = delta
    if not merged:
        return None
    items = sorted(merged.items())
    cur = 0
    for (off, w), _delta in items:
        if off != cur:
            return None
        cur += w
    period = cur
    if period < 2 or period > 256:
        return None
    return period, [(off, w, delta) for (off, w), delta in items]


def _apply_cipher_ops(enc, period, ops):
    out = bytearray(enc)
    n = len(out)
    for i in range(0, n, period):
        for off, w, delta in ops:
            if i + off + w > n:
                break
            mod = 1 << 8 * w
            cur = int.from_bytes(out[i + off : i + off + w], "little")
            out[i + off : i + off + w] = ((cur + delta) % mod).to_bytes(w, "little")
    return bytes(out)


def _verify_dynamic_body(data, body_off, period, ops):
    probe_n = max(64, (64 + period - 1) // period * period)
    if body_off + probe_n > len(data):
        return None
    head = _apply_cipher_ops(data[body_off : body_off + probe_n], period, ops)
    size1, size2, off1, ep1, off2, ep2, total = struct.unpack_from("<7I", head, 0)
    if total < 4096 or total > 67108864:
        return None
    enc_len = (total + period - 1) // period * period
    if body_off + enc_len > len(data):
        return None
    dec = _apply_cipher_ops(data[body_off : body_off + enc_len], period, ops)
    if len(dec) < total:
        return None
    if not 32 <= off1 < total or off1 + size1 > total:
        return None
    if not (off2 >= off1 + size1 and off2 + size2 <= total):
        return None
    key = dec[28:60]
    try:
        blob1 = lznt1_decompress(xor_key(dec[off1 : off1 + size1], key))
        blob2 = lznt1_decompress(xor_key(dec[off2 : off2 + size2], key))
    except Exception:
        return None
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


def _find_dynamic_body(data, pe, period, ops):
    secs = pe["sections"]
    if not secs:
        return None
    sec = secs[-1]
    opt = pe["lfanew"] + 24
    file_align = u32(data, opt + 36) or 512
    if file_align < 512 or file_align > 65536 or file_align & file_align - 1:
        return None
    sec_end = min(sec["raw"] + sec["rsize"], len(data))
    start = sec["raw"]
    rem = start % file_align
    if rem:
        start += file_align - rem
    off = start + file_align
    while off + 28 <= sec_end:
        pre = off - file_align
        head = data[pre : pre + 128]
        if sum(1 for b in head if b) >= 48 and data[
            pre + 128 : pre + file_align
        ] == b"\x00" * (file_align - 128):
            v = _verify_dynamic_body(data, off, period, ops)
            if v:
                return off, v
        off += file_align
    return None


def _dynamic_detect(data, pe):
    secs = pe["sections"]
    if not secs:
        return None
    sec = secs[-1]
    opt = pe["lfanew"] + 24
    sec_align = u32(data, opt + 32) or 4096
    expected_soi = _align_up(sec["va"] + max(sec["vsize"], 1), sec_align)
    suspicious = (
        sec["name"].startswith("UPX1")
        or sec["chars"] & 3758096384 == 3758096384
        or (
            sec["chars"] & 536870912
            and sec["rsize"] > 0
            and sec["name"].lower() not in (".text", ".code", "code")
        )
        or u32(data, opt + 56) != expected_soi
    )
    if not suspicious:
        return None
    try:
        pv = PEView(data)
        found = find_loader_entry(pv)
        if not found:
            return None
        cipher = _extract_cipher_ops(pv, found)
        if not cipher:
            return None
        period, ops = cipher
        hit = _find_dynamic_body(data, pe, period, ops)
        if not hit:
            return None
    except Exception:
        return None
    body_off, v = hit
    return body_off, v, period, ops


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
            dyn = _dynamic_detect(data, pe)
        except Exception:
            dyn = None
        if dyn:
            body, v, period, ops = dyn
            res.update(
                {
                    "verdict": "infected",
                    "error": None,
                    "variant": "dynamic-%d-byte" % period,
                    "variant_key": "dyn",
                    "cipher_period": period,
                    "cipher_ops": [[o, w, d] for o, w, d in ops],
                    "body_file_off": hex(body),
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
            if fo is None:
                break
            sec = pe.sec_of(cur)
            rem = pe.data[fo : sec["raw"] + sec["rsize"]] if sec else pe.data[fo:]
            if len(rem) >= 8 and rem[:8] == b"\x00" * 8:
                break
            ins = pe.disasm_one(cur)
            if ins is None:
                if rem and all(b in (0, 204) for b in rem):
                    break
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
                if ins.address == start_rva and ins.op_str.startswith("0x"):
                    nxt = pe.disasm_one(ins.address + ins.size)
                    t = _target_of_jmp(ins)
                    if (
                        t is not None
                        and nxt is not None
                        and nxt.mnemonic
                        in (
                            "ret",
                            "retf",
                        )
                    ):
                        work.append(t)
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


def _import_map(pe):
    data = pe.data
    lf = pe.pe["lfanew"]
    opt = lf + 24
    is64 = pe.is64
    dd = opt + (112 if is64 else 96)
    try:
        imp_rva, _imp_sz = struct.unpack_from("<II", data, dd + 8)
    except Exception:
        return {}
    if not imp_rva:
        return {}
    ptr_sz = 8 if is64 else 4
    ptr_fmt = "<Q" if is64 else "<I"
    ord_flag = 1 << (ptr_sz * 8 - 1)
    fo = pe.rva2fo(imp_rva)
    if fo is None:
        return {}
    out: dict[int, tuple[str, str]] = {}
    while fo is not None and fo + 20 <= len(data):
        oft, _ts, _fc, name_rva, ft = struct.unpack_from("<IIIII", data, fo)
        if not (oft or name_rva or ft):
            break
        dll = ""
        if name_rva:
            nfo = pe.rva2fo(name_rva)
            if nfo is not None:
                end = data.find(b"\0", nfo)
                if end < 0:
                    end = min(len(data), nfo + 260)
                dll = data[nfo:end].decode("latin1", errors="replace")
        tfo = pe.rva2fo(oft if oft else ft)
        i = 0
        while tfo is not None and i < 20000 and tfo + (i + 1) * ptr_sz <= len(data):
            val = struct.unpack_from(ptr_fmt, data, tfo + i * ptr_sz)[0]
            if not val:
                break
            if val & ord_flag:
                name = "ord#%d" % (val & 65535)
            else:
                hfo = pe.rva2fo(val & 2147483647)
                if hfo is None or hfo + 2 > len(data):
                    name = "?"
                else:
                    end = data.find(b"\0", hfo + 2)
                    if end < 0:
                        end = min(len(data), hfo + 262)
                    name = data[hfo + 2 : end].decode("latin1", errors="replace")
            out[ft + i * ptr_sz] = (dll, name)
            i += 1
        fo += 20
    return out


def _thunk_targets(pe):
    targets: dict[int, int] = {}
    for sec in pe.sections:
        if not (sec["chars"] & 536870912) or not sec["rsize"]:
            continue
        raw = pe.data[sec["raw"] : sec["raw"] + sec["rsize"]]
        st = 0
        while True:
            i = raw.find(b"\xff\x25", st)
            if i < 0 or i + 6 > len(raw):
                break
            site = sec["va"] + i
            disp = struct.unpack_from("<I", raw, i + 2)[0]
            if pe.is64:
                slot = (site + 6 + disp) & 4294967295
            else:
                slot = (
                    (disp - pe.image_base) & 4294967295
                    if disp >= pe.image_base
                    else disp
                )
            targets.setdefault(site, slot)
            st = i + 1
    return targets


def _count_direct_callers(pe, target_rva):
    n = 0
    for sec in pe.sections:
        if not (sec["chars"] & 536870912) or not sec["rsize"]:
            continue
        raw = pe.data[sec["raw"] : sec["raw"] + sec["rsize"]]
        st = 0
        while True:
            i = raw.find(b"\xe8", st)
            if i < 0 or i + 5 > len(raw):
                break
            rel = struct.unpack_from("<i", raw, i + 1)[0]
            if (sec["va"] + i + 5 + rel) & 4294967295 == target_rva:
                n += 1
            st = i + 1
    return n


def _pick_preferred_unused_import(pe, hook_rva):
    imps = _import_map(pe)
    if not imps:
        return None
    used_slots = set(_thunk_targets(pe).values())
    preferred = ("_initterm", "_initterm_e", "memset")
    cands = [
        (slot, dll, name)
        for slot, (dll, name) in imps.items()
        if name in preferred and slot not in used_slots
    ]
    if len(cands) > 1:
        callers = _count_direct_callers(pe, hook_rva)
        pref_name = "memset" if callers > 4 else "_initterm"
        picked = [c for c in cands if c[2] == pref_name]
        if len(picked) == 1:
            cands = picked
    if len(cands) != 1:
        return None
    return cands[0]


def _make_orig_thunk(pe, hook_rva, slot):
    if pe.is64:
        disp = (slot - (hook_rva + 6)) & 4294967295
    else:
        disp = (slot + pe.image_base) & 4294967295
    return b"\xff\x25" + struct.pack("<I", disp)


def _resolve_original_thunk(pe, hook_rva):
    picked = _pick_preferred_unused_import(pe, hook_rva)
    if picked is None:
        return None, None, None
    slot, dll, name = picked
    fo = pe.rva2fo(hook_rva)
    if fo is None or fo + 6 > len(pe.data):
        return None, None, None
    orig = _make_orig_thunk(pe, hook_rva, slot)
    disp = struct.unpack_from("<I", orig, 2)[0]
    if pe.data[fo + 5] != (disp >> 24) & 255:
        return None, None, None
    return orig, slot, dll + "!" + name


def find_thunk_loader_entry(pe):
    data = pe.data
    for sec in pe.sections:
        if not (sec["chars"] & 536870912) or not sec["rsize"]:
            continue
        raw = data[sec["raw"] : sec["raw"] + sec["rsize"]]
        st = 0
        while True:
            i = raw.find(b"\xe9", st)
            if i < 0 or i + 6 > len(raw):
                break
            st = i + 1
            old_pad = (
                i + 12 <= len(raw)
                and raw[i + 5] == 0
                and raw[i + 6 : i + 12] == b"\xcc" * 6
            )
            short_pad = (
                not pe.is64
                and i + 8 <= len(raw)
                and raw[i + 5] == 0
                and raw[i + 6 : i + 8] == b"\xcc\xcc"
            )
            next_thunk = raw[i + 6 : i + 8] == b"\xff\x25"
            prev_thunk = i >= 6 and raw[i - 6 : i - 4] == b"\xff\x25"
            if not (old_pad or short_pad or next_thunk or prev_thunk):
                continue
            site = sec["va"] + i
            rel = struct.unpack_from("<i", raw, i + 1)[0]
            tgt = (site + 5 + rel) & 4294967295
            if not pe.is_exec_rva(tgt):
                continue
            tr = trace_loader(pe, tgt)
            if not tr:
                continue
            try:
                cif = _extract_cipher_ops(pe, {"trace": tr, "loader_start": tgt})
            except Exception:
                cif = None
            if not cif:
                continue
            orig, slot, impname = _resolve_original_thunk(pe, site)
            if not orig:
                continue
            return {
                "loader_start": tgt,
                "trace": tr,
                "hook_site": site,
                "hook_kind": "thunk_jmp",
                "trampoline": [],
                "epilogue_bytes": b"",
                "hook_len": 6,
                "orig_thunk": orig,
                "thunk_slot": slot,
                "thunk_import": impname,
            }
    return None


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


def _cookie_function_start(pe, sec, magic_fo):
    lo = max(sec["raw"], magic_fo - 80)
    allowed = {
        "mov",
        "movabs",
        "push",
        "sub",
        "add",
        "lea",
        "xor",
        "and",
        "or",
        "movzx",
        "movsx",
        "movsxd",
        "cmp",
        "test",
        "nop",
    }
    first_bytes = {72, 64, 85, 83, 86, 87, 139, 161, 137, 131, 129, 51}
    valid = []
    for st in range(lo, magic_fo):
        if pe.data[st] not in first_bytes:
            continue
        cur = st
        n = 0
        ok = False
        rva = sec["va"] + (st - sec["raw"])
        while cur <= magic_fo and n < 16:
            dis = list(
                pe.md.disasm(
                    pe.data[cur : min(len(pe.data), cur + 15)],
                    rva + (cur - st),
                    count=1,
                )
            )
            if not dis:
                break
            ins = dis[0]
            if ins.size <= 0:
                break
            if n == 0 and ins.mnemonic not in allowed:
                break
            if cur <= magic_fo < cur + ins.size:
                if ins.mnemonic in ("mov", "movabs", "cmp"):
                    ok = True
                break
            if ins.mnemonic not in allowed:
                break
            cur += ins.size
            n += 1
        if ok and n >= 2:
            valid.append(st)
    if not valid:
        return None
    return min(valid)


def find_cookie_func(pe):
    magics = [COOKIE_MAGIC]
    if pe.is64:
        magics.insert(0, struct.pack("<Q", 47936899621426))
    for s in pe.sections:
        if not s["chars"] & 536870912 or not s["rsize"]:
            continue
        raw = pe.data[s["raw"] : s["raw"] + s["rsize"]]
        for magic in magics:
            pos = raw.find(magic)
            while pos >= 0:
                fo = s["raw"] + pos
                cand_fo = _cookie_function_start(pe, s, fo)
                if cand_fo is not None:
                    return s["va"] + (cand_fo - s["raw"])
                if not pe.is64:
                    magic_rva = s["va"] + pos
                    cand = _find_caller_target_near(pe, magic_rva, 80)
                    if cand is not None:
                        return cand
                pos = raw.find(magic, pos + 1)
    return None


def find_delphi_init_target(pe, site):
    if pe.is64:
        return None
    fo = pe.rva2fo(pe.ep)
    if fo is None or fo + 16 > len(pe.data):
        return None
    if pe.data[fo : fo + 6] != b"\x55\x8b\xec\x83\xc4\xf0":
        return None
    pos = fo + 6
    if pe.data[pos : pos + 3] == b"\x53\x56\x57":
        pos += 3
    if pos + 6 > len(pe.data) or pe.data[pos] != 0xB8:
        return None
    if pe.data[pos + 5] != 0xE8 or site != pe.ep + (pos + 5 - fo):
        return None
    hits = []
    for sec in pe.sections:
        if not (sec["chars"] & 536870912) or not sec["rsize"]:
            continue
        raw = pe.data[sec["raw"] : sec["raw"] + sec["rsize"]]
        st = 0
        while True:
            i = raw.find(b"\x53\x8b\xd8\x33\xc0\xa3", st)
            if i < 0:
                break
            st = i + 1
            if i + 13 <= len(raw) and raw[i + 10 : i + 13] == b"\x6a\x00\xe8":
                hits.append(sec["va"] + i)
    if len(hits) != 1:
        return None
    return hits[0]


def _find_caller_target_near(pe, magic_rva, max_fwd):
    lo_rva = max(0, magic_rva - max_fwd)
    hi_rva = magic_rva
    for sec in pe.sections:
        if not sec["chars"] & 536870912 or not sec["rsize"]:
            continue
        raw = pe.data[sec["raw"] : sec["raw"] + sec["rsize"]]
        for i in range(len(raw) - 5):
            if raw[i] not in (232, 233):
                continue
            rel = struct.unpack_from("<i", raw, i + 1)[0]
            src_rva = sec["va"] + i
            tgt = src_rva + 5 + rel & 4294967295
            if lo_rva <= tgt <= hi_rva:
                tfo = pe.rva2fo(tgt)
                if (
                    tfo is not None
                    and tfo < len(pe.data)
                    and pe.data.find(COOKIE_MAGIC, tfo, min(len(pe.data), tfo + 256))
                    >= 0
                ):
                    return tgt
    return None


def _find_embedded_tls_loader(pe, cb_trace, cb):
    insns = cb_trace["insns"]
    for idx, ins in enumerate(insns):
        if ins.mnemonic != "jmp" or not ins.op_str.startswith("0x"):
            continue
        tgt = _target_of_jmp(ins)
        if tgt is None or tgt == cb or (not pe.is_exec_rva(tgt)):
            continue
        tr = trace_loader(pe, tgt)
        if tr is None:
            continue
        block_idx = idx
        while block_idx > 0:
            prev = insns[block_idx - 1]
            cur = insns[block_idx]
            if prev.address + prev.size != cur.address:
                break
            if prev.mnemonic in (
                "call",
                "ret",
                "retf",
                "jmp",
            ) or prev.mnemonic.startswith("j"):
                break
            block_idx -= 1
        block_start = insns[block_idx].address
        loader_trace = trace_loader(pe, block_start) or tr
        hook_len = 0
        for li in loader_trace["insns"]:
            if li.mnemonic == "jmp" and li.address >= block_start:
                hook_len = li.address + li.size - block_start
                break
        epilogue = None
        for ri, ri_ins in enumerate(insns):
            if ri_ins.mnemonic != "ret":
                continue
            j = ri
            while j > 0:
                prev = insns[j - 1]
                if prev.address + prev.size != insns[j].address:
                    break
                if prev.mnemonic in ("pop", "leave") or (
                    prev.mnemonic in ("add", "sub") and "rsp" in prev.op_str
                ):
                    j -= 1
                else:
                    break
            block = insns[j : ri + 1]
            if all(
                a.address + a.size == b.address for a, b in itertools.pairwise(block)
            ):
                epilogue = b"".join(bytes(a.bytes) for a in block)
                break
        if epilogue and hook_len >= len(epilogue) and (hook_len <= 64):
            return {
                "loader_start": block_start,
                "trace": loader_trace,
                "hook_site": block_start,
                "hook_kind": "tls_epilogue",
                "trampoline": [],
                "epilogue_bytes": epilogue,
                "hook_len": hook_len,
            }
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
    for site, tgt in linear_calls(pe, ep, 1024):
        candidates.append((site, tgt, "ep_call"))
    for cb in pe.tls_callbacks():
        if not pe.is_exec_rva(cb):
            continue
        for site, tgt in linear_calls(pe, cb, 1024):
            candidates.append((site, tgt, "tls_call"))
        candidates.append((cb, cb, "tls_self"))
    for site, tgt, kind in candidates:
        if not pe.is_exec_rva(tgt):
            continue
        tr = trace_loader(pe, tgt)
        if tr:
            if kind == "tls_self":
                special = _find_embedded_tls_loader(pe, tr, tgt)
                if special:
                    return special
            return {
                "loader_start": tgt,
                "trace": tr,
                "hook_site": site,
                "hook_kind": kind,
                "trampoline": [],
                "epilogue_bytes": b"",
                "hook_len": 0,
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
                    "epilogue_bytes": b"",
                    "hook_len": 0,
                }
    return (
        find_thunk_loader_entry(pe)
        or find_stub_loader_entry(pe)
        or find_call_stub_loader_entry(pe)
    )


def _find_call_xref_to(pe, target_rva):
    for sec in pe.sections:
        if not (sec["chars"] & 536870912) or not sec["rsize"]:
            continue
        raw = pe.data[sec["raw"] : sec["raw"] + sec["rsize"]]
        st = 0
        while True:
            i = raw.find(b"\xe8", st)
            if i < 0 or i + 5 > len(raw):
                break
            st = i + 1
            rel = struct.unpack_from("<i", raw, i + 1)[0]
            src = sec["va"] + i
            if (src + 5 + rel) & 4294967295 == target_rva:
                return src
    return None


def _stub_jmp_target(pe, site):
    cur = site
    for _ in range(8):
        ins = pe.disasm_one(cur)
        if ins is None:
            return None
        if ins.mnemonic == "jmp":
            if not ins.op_str.startswith("0x"):
                return None
            try:
                return int(ins.op_str, 16)
            except Exception:
                return None
        if ins.mnemonic not in (
            "push",
            "mov",
            "movabs",
            "lea",
            "sub",
            "add",
            "nop",
            "xor",
        ):
            return None
        cur += ins.size
        if cur - site > 32:
            return None
    return None


def find_stub_loader_entry(pe):
    targets = set()
    for sec in pe.sections:
        if not (sec["chars"] & 536870912) or not sec["rsize"]:
            continue
        raw = pe.data[sec["raw"] : sec["raw"] + sec["rsize"]]
        st = 0
        while True:
            i = raw.find(b"\xe8", st)
            if i < 0 or i + 5 > len(raw):
                break
            st = i + 1
            src = sec["va"] + i
            rel = struct.unpack_from("<i", raw, i + 1)[0]
            tgt = (src + 5 + rel) & 4294967295
            if tgt != src and pe.is_exec_rva(tgt):
                targets.add(tgt)
    for site in sorted(targets):
        fo = pe.rva2fo(site)
        if fo is None:
            continue
        b0 = pe.data[fo]
        if not (
            b0 == 0xE9
            or 0x50 <= b0 <= 0x57
            or b0 in (0xFF, 0x41, 0x48, 0x49, 0x4A, 0x4B, 0x4C, 0x4D, 0x4E, 0x4F)
        ):
            continue
        if _stub_jmp_target(pe, site) is None:
            continue
        tr = trace_loader(pe, site)
        if not tr:
            continue
        try:
            cif = _extract_cipher_ops(pe, {"trace": tr, "loader_start": site})
        except Exception:
            cif = None
        if not cif:
            continue
        picked = _pick_preferred_unused_import(pe, site)
        if picked is None:
            continue
        slot, dll, name = picked
        orig = _make_orig_thunk(pe, site, slot)
        return {
            "loader_start": site,
            "trace": tr,
            "hook_site": site,
            "hook_kind": "thunk_stub",
            "trampoline": [],
            "epilogue_bytes": b"",
            "hook_len": 6,
            "orig_thunk": orig,
            "thunk_slot": slot,
            "thunk_import": dll + "!" + name,
        }
    return None


def find_call_stub_loader_entry(pe):
    for sec in pe.sections:
        if not (sec["chars"] & 536870912) or not sec["rsize"]:
            continue
        raw = pe.data[sec["raw"] : sec["raw"] + sec["rsize"]]
        st = 0
        while True:
            i = raw.find(b"\xe8", st)
            if i < 0 or i + 6 > len(raw):
                break
            st = i + 1
            nxt = raw[i + 5]
            if nxt in (0xC2, 0xCB):
                if nxt == 0xC2 and i + 8 > len(raw):
                    continue
            elif nxt != 0xC3:
                continue
            stub_rva = sec["va"] + i
            rel = struct.unpack_from("<i", raw, i + 1)[0]
            tgt = (stub_rva + 5 + rel) & 4294967295
            if tgt == stub_rva or not pe.is_exec_rva(tgt):
                continue
            tr = trace_loader(pe, stub_rva)
            if not tr:
                continue
            site = _find_call_xref_to(pe, stub_rva)
            if site is None:
                continue
            return {
                "loader_start": stub_rva,
                "trace": tr,
                "hook_site": site,
                "hook_kind": "ep_call",
                "trampoline": [],
                "epilogue_bytes": b"",
                "hook_len": 0,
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
        if not bad and seen_src and (end_rva is not None):
            return ts["va"] + (start_fo - ts["raw"]), end_rva
    return None


def _fill_for_range(data, fo_start, fo_end, sec_raw, sec_raw_end):
    before = data[max(sec_raw, fo_start - 8) : fo_start]
    after = data[fo_end : min(sec_raw_end, fo_end + 8)]
    if (
        before
        and after
        and all(b == before[-1] for b in before[-4:])
        and (before[-1] == after[0])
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
    mv = memoryview(b)
    step = 1 << 20
    s = 0
    for start in range(0, len(b), step):
        s += sum(mv[start : start + step].cast("H"))
    while s >> 16:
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
    dyn_insert = r.get("variant_key") == "dyn"
    sh = opt + opt_size + (nsec - 1) * 40
    cur_vsize = struct.unpack_from("<I", out, sh + 8)[0]
    cur_name = bytes(out[sh : sh + 8])
    if cur_name.startswith(b"UPX1"):
        if len(cur_name) > 5 and cur_name[5:6] == b"c":
            orig_name = b".reloc\x00\x00"
        else:
            orig_name = b".rsrc\x00\x00\x00"
    else:
        orig_name = cur_name
        if cur_name.startswith(b".rsrc"):
            is64_dir = struct.unpack_from("<H", out, opt)[0] == 523
            dd_dir = opt + (112 if is64_dir else 96)
            rel_rva, _rel_sz = struct.unpack_from("<II", out, dd_dir + 5 * 8)
            if rel_rva and sec["va"] <= rel_rva < sec["va"] + max(
                sec["vsize"], old_raw
            ):
                orig_name = b".reloc\x00\x00"
    orig_vsize = None
    if info.get("hook_kind") in ("thunk_jmp", "thunk_stub") and orig_name.startswith(
        b".reloc"
    ):
        area = out[sec_raw:old_raw_off]
        last_nz = -1
        for k in range(len(area) - 1, -1, -1):
            if area[k]:
                last_nz = k
                break
        if last_nz >= 0:
            cand = _align_up(last_nz + 1, 4) + 12
            if 0 < cand <= old_raw:
                orig_vsize = cand
    if orig_vsize is None:
        if dyn_insert:
            if cur_vsize < removed:
                raise ValueError(
                    "VirtualSize section cuoi khong hop le: %#x" % cur_vsize
                )
            orig_vsize = cur_vsize - removed
            if orig_vsize <= 0:
                orig_vsize = old_raw
        else:
            orig_vsize = old_raw
    out[sh : sh + 8] = orig_name
    out[sh + 8 : sh + 12] = struct.pack("<I", orig_vsize)
    out[sh + 16 : sh + 20] = struct.pack("<I", old_raw)
    if orig_name.startswith(b".reloc"):
        chars = 1107296320
    elif orig_name.startswith(b".rsrc"):
        chars = 1073741888
    else:
        chars = struct.unpack_from("<I", out, sh + 36)[0]
    out[sh + 36 : sh + 40] = struct.pack("<I", chars)
    sec_align = struct.unpack_from("<I", out, opt + 32)[0] or 4096
    size_of_image = _align_up(sec["va"] + max(orig_vsize, 1), sec_align)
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
    pe_after = pe_sections(bytes(new_out))
    last_after = pe_after["sections"][-1]
    if (
        last_after["raw"] != sec_raw
        or last_after["rsize"] != old_raw
        or last_after["vsize"] != orig_vsize
    ):
        raise ValueError("header section cuoi sau khi phuc hoi khong khop")
    info.update(
        {
            "section_cu": orig_name.rstrip(b"\x00").decode("latin1"),
            "old_raw_size": hex(old_raw),
            "old_vsize": hex(orig_vsize),
            "cat_bo_byte": removed,
            "file_off_cat": [hex(old_raw_off), hex(inf_end)],
            "size_of_image_moi": hex(size_of_image),
            "file_size_sau": len(new_out),
            "overlay_con_lai": max(0, len(new_out) - (sec_raw + old_raw)),
            "kieu_ghi": "chen" if dyn_insert else "ghi_de",
        }
    )
    return new_out


def _resolve_ep_jmp(pe, data, site, fo_site):
    if pe.is64:
        window = data[fo_site + 5 : fo_site + 5 + 256]
        for i in range(len(window) - 5):
            if window[i : i + 3] == b"H\x83\xc4":
                imm = window[i + 3]
                popop = window[i + 4]
                if popop in (88, 89, 90, 91, 92, 93, 94, 95) and window[i + 5] == 195:
                    prologue = bytes([popop - 8]) + b"H\x83\xec" + bytes([imm])
                    if len(prologue) == 5:
                        return site, prologue
                if (
                    window[i : i + 6] == b"H\x81\xc4"
                    and window[i + 6] in (88, 89, 90, 91, 92, 93, 94, 95)
                    and (window[i + 7] == 195)
                ):
                    pass
        return None, None
    window = data[fo_site : fo_site + 72]
    for i in range(5, min(len(window) - 4, 64)):
        if window[i : i + 3] == b"SVW" and window[i + 3 : i + 4] == b"\xb8":
            start = i
            if i > 0 and window[i - 1] in (80, 81, 82, 83, 84, 85, 86, 87):
                start = i - 1
            if start >= 5:
                return site + start, None
    for delta in range(5, min(len(window) - 8, 64)):
        if window[delta] in (0, 204, 144):
            continue
        start_rva = site + delta
        insns = list(
            pe.md.disasm(data[fo_site + delta : fo_site + delta + 32], start_rva)
        )
        if len(insns) < 4:
            continue
        if insns[0].mnemonic not in ("push", "sub", "lea", "mov"):
            continue
        bad = False
        for ins in insns[:6]:
            if ins.mnemonic in (
                "int3",
                "ud2",
                "hlt",
                "ret",
                "retf",
                "in",
                "out",
                "std",
            ):
                bad = True
                break
            if ins.mnemonic.startswith("j") and ins.op_str.startswith("0x"):
                try:
                    tgt = int(ins.op_str, 16)
                except Exception:
                    bad = True
                    break
                if tgt <= start_rva:
                    bad = True
                    break
            if ins.mnemonic == "call" and ins.op_str.startswith("0x"):
                try:
                    tgt = int(ins.op_str, 16)
                except Exception:
                    bad = True
                    break
                if tgt < 0 or tgt > 268435456:
                    bad = True
                    break
        if not bad:
            return start_rva, None
    return None, None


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
        "variant_key": r.get("variant_key"),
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
                if raw[i] != 233:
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
                if any((a <= fa < b for a, b in runs)):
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
    if fo_site is None or fo_site + 6 > len(out):
        raise ValueError("hook site khong hop le: %#x" % site)
    cookie = find_cookie_func(pe)
    if cookie is not None:
        if pe.is64:
            if not (
                data[max(0, fo_site - 4) : fo_site] == b"H\x83\xec("
                and data[fo_site + 5 : fo_site + 9] == b"H\x83\xc4("
            ):
                cookie = None
        else:
            nxt = data[fo_site + 5 : fo_site + 8]
            if not (nxt[:1] == b"\xe9" or nxt == b"\xc2\x00\x00"):
                cookie = None
    hk = found["hook_kind"]
    delphi_target = None
    if hk == "ep_call" and cookie is None:
        delphi_target = find_delphi_init_target(pe, site)
    call_target = cookie if cookie is not None else delphi_target
    if hk == "ep_jmp":
        if data[fo_site] != 233:
            raise ValueError("hook site khong phai jmp rel32: %#x" % site)
        orig_ep, prologue = _resolve_ep_jmp(pe, data, site, fo_site)
        if orig_ep is None:
            raise ValueError(
                "khong xac dinh duoc entry point goc cua hook jmp: %#x" % site
            )
        if prologue:
            if fo_site + len(prologue) > len(out):
                raise ValueError("prologue entry point vuot file")
            out[fo_site : fo_site + len(prologue)] = prologue
            info["prologue_ep"] = prologue.hex()
        else:
            out[fo_site : fo_site + 5] = b"\x90" * 5
            struct.pack_into("<I", out, pe.opt + 16, orig_ep)
            info["entry_point_goc"] = hex(orig_ep)
        info["da_sua_hook"] = True
    elif hk == "tls_epilogue":
        epi = found["epilogue_bytes"] or b""
        hlen = int(found["hook_len"] or 0)
        if not epi or hlen < len(epi) or hlen > 64 or (fo_site + hlen > len(out)):
            raise ValueError("khong du thong tin khoi phuc TLS callback: %#x" % site)
        out[fo_site : fo_site + len(epi)] = epi
        if hlen > len(epi):
            out[fo_site + len(epi) : fo_site + hlen] = b"\xcc" * (hlen - len(epi))
        info["epilogue_tls"] = epi.hex()
        info["da_sua_hook"] = True
    elif hk in ("ep_call", "tls_call") and call_target is not None:
        if data[fo_site] != 232:
            raise ValueError("hook site khong phai call rel32: %#x" % site)
        rel = call_target - (site + 5)
        out[fo_site + 1 : fo_site + 5] = struct.pack("<i", rel)
        if cookie is not None:
            info["cookie_func"] = hex(cookie)
        else:
            info["restored_call"] = hex(call_target)
        info["da_sua_hook"] = True
    elif hk in ("ep_call", "tls_call"):
        if data[fo_site] != 232:
            raise ValueError("hook site khong phai call rel32: %#x" % site)
        out[fo_site : fo_site + 5] = b"\x90" * 5
        info["da_sua_hook"] = True
    elif hk in ("thunk_jmp", "thunk_stub"):
        orig = found.get("orig_thunk")
        if not orig or len(orig) != 6:
            raise ValueError("khong xac dinh duoc thunk goc: %#x" % site)
        out[fo_site : fo_site + 6] = orig
        info["thunk_goc"] = orig.hex()
        if found.get("thunk_import"):
            info["hook_import"] = found["thunk_import"]
        info["da_sua_hook"] = True
    else:
        raise ValueError("hook kind khong ho tro: %s @ %#x" % (hk, site))
    out = _restore_section_and_cut(out, pe, r, info)
    rr = phan_tich(bytes(out))
    if rr["verdict"] != "clean":
        raise ValueError(
            "sau khi khu van con %s: %s"
            % (rr["verdict"], rr.get("variant") or rr.get("error"))
        )
    pe_chk = pe_sections(bytes(out))
    if len(pe_chk["sections"]) != len(pe.sections):
        raise ValueError("so section sau khi khu khong khop")
    last_chk = pe_chk["sections"][-1]
    if last_chk["raw"] != pe.sections[-1]["raw"]:
        raise ValueError("section cuoi sau khi khu khong hop le")
    if hk == "tls_epilogue":
        epi = found["epilogue_bytes"] or b""
        if bytes(out[fo_site : fo_site + len(epi)]) != epi:
            raise ValueError("TLS callback epilogue chua duoc khoi phuc")
    if hk in ("thunk_jmp", "thunk_stub"):
        orig = found.get("orig_thunk") or b""
        if bytes(out[fo_site : fo_site + 6]) != orig:
            raise ValueError("thunk goc chua duoc khoi phuc")
    if hk == "ep_jmp" and data[fo_site] != 233:
        raise ValueError("hook site khong phai jmp rel32")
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


def resolve_reparse_target(path: str) -> str | None:
    if os.name != "nt":
        return None
    try:
        st = os.lstat(path)
        attrs = getattr(st, "st_file_attributes", 0)
        if not attrs & 1024:
            return None
        k32: Any = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.CreateFileW.argtypes = [
            ctypes.c_wchar_p,
            ctypes.c_ulong,
            ctypes.c_ulong,
            ctypes.c_void_p,
            ctypes.c_ulong,
            ctypes.c_ulong,
            ctypes.c_void_p,
        ]
        k32.CreateFileW.restype = ctypes.c_void_p
        k32.DeviceIoControl.argtypes = [
            ctypes.c_void_p,
            ctypes.c_ulong,
            ctypes.c_void_p,
            ctypes.c_ulong,
            ctypes.c_void_p,
            ctypes.c_ulong,
            ctypes.POINTER(ctypes.c_ulong),
            ctypes.c_void_p,
        ]
        k32.DeviceIoControl.restype = ctypes.c_int
        k32.CloseHandle.argtypes = [ctypes.c_void_p]
        k32.CloseHandle.restype = ctypes.c_int
        handle = k32.CreateFileW(
            path,
            0x80000000,
            7,
            None,
            3,
            0x00200000 | 0x02000000,
            None,
        )
        if handle in (None, 0) or handle == ctypes.c_void_p(-1).value:
            return None
        try:
            buf = ctypes.create_string_buffer(16 * 1024)
            returned = ctypes.c_ulong(0)
            if not k32.DeviceIoControl(
                handle,
                FSCTL_GET_REPARSE_POINT,
                None,
                0,
                buf,
                len(buf),
                ctypes.byref(returned),
                None,
            ):
                return None
            raw = buf.raw[: returned.value]
        finally:
            k32.CloseHandle(handle)
        if len(raw) < 12:
            return None
        tag = struct.unpack_from("<I", raw, 0)[0]
        if tag != IO_REPARSE_TAG_APPEXECLINK:
            return None
        payload = raw[8:]
        off = 4
        strings: list[str] = []
        while off + 2 <= len(payload):
            end = off
            while end + 1 < len(payload) and payload[end : end + 2] != b"\x00\x00":
                end += 2
            s = payload[off:end].decode("utf-16le", errors="replace")
            strings.append(s)
            off = end + 2
            if off >= len(payload):
                break
        if len(strings) >= 3 and strings[2]:
            return strings[2]
    except Exception:
        return None
    return None


def save_quarantine(qdir: str, src_path: str, data: bytes) -> str:
    base = os.path.basename(src_path)
    n = 0
    while True:
        suffix = ".infected" if n == 0 else ".%d.infected" % n
        cand = os.path.join(qdir, base + suffix)
        try:
            with open(cand, "xb") as f:
                f.write(data)
                f.flush()
                os.fsync(f.fileno())
            return cand
        except FileExistsError:
            n += 1
            continue


def save_extracted_sample(dest_dir: str, src_path: str, data: bytes) -> str:
    base = os.path.basename(src_path)
    stem, ext = os.path.splitext(base)
    if not ext:
        ext = ".exe"
    n = 0
    while True:
        name = base if n == 0 else "%s.%d%s" % (stem, n, ext)
        cand = os.path.join(dest_dir, name)
        if os.path.exists(cand):
            n += 1
            continue
        created = False
        try:
            with open(cand, "xb") as f:
                created = True
                f.write(data)
                f.flush()
                os.fsync(f.fileno())
            return cand
        except FileExistsError:
            n += 1
            continue
        except Exception:
            if created:
                try:
                    os.remove(cand)
                except Exception:
                    pass
            raise


def iter_files(roots, exts, exclude_dirs=(), walk_errors=None):
    seen_files = set()
    seen_dirs = set()
    excluded_abs = {os.path.normcase(os.path.abspath(d)) for d in exclude_dirs if d}
    excluded_real = set()
    for d in exclude_dirs:
        if not d:
            continue
        try:
            excluded_real.add(os.path.normcase(os.path.realpath(d)))
        except Exception:
            pass

    def is_excluded(path):
        if not excluded_abs:
            return False
        try:
            if os.path.normcase(os.path.abspath(path)) in excluded_abs:
                return True
            return os.path.normcase(os.path.realpath(path)) in excluded_real
        except Exception:
            return False

    def record_walk_error(path, err):
        if walk_errors is not None:
            walk_errors.append((path, str(err)))

    for root in roots:
        if os.path.isfile(root):
            if os.path.splitext(root)[1].lower() in exts:
                try:
                    rp = os.path.realpath(root)
                except Exception:
                    rp = root
                if rp not in seen_files:
                    seen_files.add(rp)
                    yield root
            continue
        stack = [root]
        while stack:
            cur = stack.pop()
            if is_excluded(cur):
                continue
            try:
                cur_real = os.path.normcase(os.path.realpath(cur))
            except Exception:
                cur_real = os.path.normcase(os.path.abspath(cur))
            if cur_real in seen_dirs:
                continue
            seen_dirs.add(cur_real)
            try:
                entries = sorted(os.scandir(cur), key=lambda e: e.name.lower())
            except OSError as e:
                record_walk_error(cur, e)
                continue
            subdirs = []
            for ent in entries:
                p = ent.path
                try:
                    is_dir = ent.is_dir(follow_symlinks=True)
                except OSError as e:
                    record_walk_error(p, e)
                    continue
                if is_dir:
                    subdirs.append(p)
                    continue
                ln = ent.name.lower()
                if ln.endswith(SKIP_SUFFIXES):
                    continue
                if os.path.splitext(ln)[1] not in exts:
                    continue
                try:
                    rp = os.path.realpath(p)
                except Exception:
                    rp = p
                if rp in seen_files:
                    continue
                seen_files.add(rp)
                yield p
            stack.extend(reversed(subdirs))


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


def write_atomic(path, content):
    tmp = path + ".khu_mtb_tmp"
    orig_mode = None
    try:
        orig_mode = stat.S_IMODE(os.stat(path).st_mode)
    except Exception:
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
    if info.get("hook_kind") in ("ep_call", "tls_call") and (
        not info.get("cookie_func") and not info.get("restored_call")
    ):
        return (
            "KHONG",
            "da khu virus nhung khong xac dinh duoc ham dich goc cua call hook (khong phai __security_init_cookie), da NOP call; khong dam bao file chay binh thuong",
        )
    if info.get("variant_key") == "dyn":
        if overlay:
            return (
                "CO",
                "da khu thanh cong, cat block virus chen vao section cuoi; du lieu goc va overlay (%d byte) con nguyen"
                % overlay,
            )
        return (
            "CO",
            "da khu thanh cong, cat block virus chen vao section cuoi; du lieu goc con nguyen",
        )
    if overlay == 0:
        return "CO", "da khu thanh cong, khong co overlay bi ghi de"
    return (
        "KHONG",
        "da khu cau truc virus nhung overlay bi ghi de %d byte (con lai %d byte), khong the khoi phuc tu file nhiem"
        % (removed, overlay),
    )


def is_pe_file(data: bytes) -> bool:
    if len(data) < 64 or data[:2] != b"MZ":
        return False
    lf = u32(data, 60)
    return lf + 24 <= len(data) and data[lf : lf + 4] == b"PE\x00\x00"


def output_base_dir() -> str:
    if "__compiled__" in globals() or getattr(sys, "frozen", False):
        base = os.path.abspath(sys.argv[0])
    else:
        base = os.path.abspath(__file__)
    return os.path.dirname(base) or os.getcwd()


def unique_txt_path(directory: str, prefix: str, stamp: str) -> str:
    base = os.path.join(directory, "%s_%s" % (prefix, stamp))
    cand = base + ".txt"
    n = 1
    while os.path.exists(cand):
        cand = "%s_%d.txt" % (base, n)
        n += 1
    return cand


def process_file_entry(
    p: str,
    extract_only: bool,
    report_only: bool,
    dump_all: bool,
    quarantine_dir: str,
    extract_dir: str | None,
    max_bytes: int,
) -> tuple[list[tuple[str, str]], dict[str, int]]:
    events: list[tuple[str, str]] = []
    cnt: dict[str, int] = {}

    def bump(key: str, amount: int = 1) -> None:
        cnt[key] = cnt.get(key, 0) + amount

    def rep(msg: str) -> None:
        events.append(("report", msg))

    def out(msg: str) -> None:
        events.append(("print", msg))

    def suspect_line(p: str, rec: dict[str, Any], suffix: str) -> None:
        line = "%s | %s%s" % (p, rec.get("error") or "khong xac minh duoc", suffix)
        events.append(("suspect", line))

    bump("seen")
    try:
        size = os.path.getsize(p)
    except OSError as e:
        bump("unread")
        rep("[KHONG DOC DUOC] %s | loi=khong doc duoc size: %s" % (p, e))
        return events, cnt
    if max_bytes and size > max_bytes:
        bump("skip_big")
        return events, cnt
    read_only_mode = extract_only or report_only or dump_all
    data: bytes | None = None
    read_path = p
    read_err: Exception | None = None
    try:
        try:
            with open(p, "rb") as f:
                data = f.read()
        except PermissionError:
            if read_only_mode:
                raise
            fix_file_access(p)
            with open(p, "rb") as f:
                data = f.read()
    except Exception as e:
        read_err = e
        resolved = resolve_reparse_target(p)
        if resolved:
            if os.path.isfile(resolved):
                try:
                    with open(resolved, "rb") as f:
                        data = f.read()
                    read_path = resolved
                    read_err = None
                except Exception as e2:
                    read_err = e2
            else:
                read_err = FileNotFoundError(
                    "alias tro den %s khong ton tai" % resolved
                )
    if data is None:
        bump("unread")
        rep("[KHONG DOC DUOC] %s | loi=%s" % (p, read_err))
        return events, cnt
    bump("read")
    extra = " | nguon_thuc_te=%s" % read_path if read_path != p else ""
    try:
        r = phan_tich(data)
    except Exception as e:
        out("[!] loi phan tich: %s (%s)" % (p, e))
        bump("err")
        return events, cnt
    verdict = r.get("verdict")
    if verdict == "suspect":
        bump("suspect")
        suspect_line(p, r, extra)
        if not (dump_all or extract_only):
            return events, cnt
    if verdict == "infected":
        bump("inf")
    if dump_all:
        if is_pe_file(data):
            bump("pe_valid")
            sha = sha256(data)
            try:
                if extract_dir is None:
                    raise ValueError("thieu thu muc dich")
                out_path = save_extracted_sample(extract_dir, p, data)
                with open(out_path, "rb") as f:
                    copied = f.read()
                if sha256(copied) != sha or len(copied) != len(data):
                    raise ValueError("byte sau khi copy khong khop")
                bump("dumped")
                rep(
                    "[DA COPY] %s | dich=%s | variant=%s | sha256=%s | size=%d%s"
                    % (
                        p,
                        out_path,
                        r.get("variant") or "-",
                        sha,
                        len(data),
                        extra,
                    )
                )
            except Exception as e:
                bump("err")
                rep(
                    "[THAT BAI] %s | ly_do=khong copy duoc file PE vao thu muc dich: %s | variant=%s | sha_truoc=%s%s"
                    % (p, e, r.get("variant") or "-", sha, extra)
                )
        return events, cnt
    if report_only:
        if verdict == "infected":
            sha = sha256(data)
            rep(
                "[PHAT HIEN] %s | variant=%s | sha256=%s | size=%d%s"
                % (p, r.get("variant"), sha, len(data), extra)
            )
        return events, cnt
    if extract_only:
        if verdict not in ("suspect", "infected"):
            return events, cnt
        sha = sha256(data)
        if verdict == "suspect":
            extract_reason = "nghi nhiem (suspect): %s" % (
                r.get("error") or "khong xac minh duoc"
            )
        else:
            try:
                clean, _info = khu_file_bytes(data)
                if phan_tich(clean).get("verdict") != "clean":
                    raise ValueError("ket qua khu thu nghiem khong sach")
            except Exception as e:
                bump("uncleanable")
                extract_reason = "khong khu duoc: %s" % e
            else:
                rep(
                    "[BO QUA] %s | ly_do=khu duoc (khong phai mau la) | variant=%s | sha256=%s | size=%d%s"
                    % (p, r.get("variant"), sha, len(data), extra)
                )
                return events, cnt
        try:
            if extract_dir is None:
                raise ValueError("thieu thu muc trich xuat")
            out_path = save_extracted_sample(extract_dir, p, data)
            with open(out_path, "rb") as f:
                copied = f.read()
            if sha256(copied) != sha or len(copied) != len(data):
                raise ValueError("byte sau khi copy khong khop")
            bump("extracted")
            rep(
                "[DA TRICH XUAT] %s | dich=%s | ly_do=%s | variant=%s | sha256=%s | size=%d%s"
                % (
                    p,
                    out_path,
                    extract_reason,
                    r.get("variant") or "-",
                    sha,
                    len(data),
                    extra,
                )
            )
        except Exception as e:
            bump("err")
            rep(
                "[THAT BAI] %s | ly_do=khong copy duoc mau la vao thu muc trich xuat: %s | variant=%s | sha_truoc=%s%s"
                % (p, e, r.get("variant") or "-", sha, extra)
            )
        return events, cnt
    if verdict != "infected":
        return events, cnt
    sha = sha256(data)
    qpath = ""
    if quarantine_dir:
        try:
            qpath = save_quarantine(quarantine_dir, read_path, data)
        except Exception as e:
            bump("err")
            rep(
                "[THAT BAI] %s | co_the_chay=KHONG | ly_do=khong copy duoc file nhiem vao quarantine: %s | variant=%s | sha_truoc=%s%s"
                % (p, e, r.get("variant"), sha, extra)
            )
            return events, cnt
    try:
        clean, info = khu_file_bytes(data)
        if phan_tich(clean).get("verdict") != "clean":
            raise ValueError("ket qua khu khong sach")
        expected_sha = sha256(clean)
        write_atomic(read_path, clean)
        with open(read_path, "rb") as f:
            after = f.read()
        if phan_tich(after).get("verdict") != "clean":
            raise ValueError("file sau khi ghi van con infection")
        if sha256(after) != expected_sha:
            raise ValueError("byte sau khi ghi khong khop")
        bump("clean")
        co_the_chay, ly_do = _classify_rescue(info)
        if co_the_chay == "CO":
            bump("run_ok")
        else:
            bump("run_no")
        rep(
            "[THANH CONG] %s | co_the_chay=%s | ly_do=%s | variant=%s | quarantine=%s | sha_sau=%s | size_sau=%d%s"
            % (
                p,
                co_the_chay,
                ly_do,
                r.get("variant"),
                qpath or "KHONG",
                expected_sha,
                len(clean),
                extra,
            )
        )
    except Exception as e:
        bump("err")
        rep(
            "[THAT BAI] %s | co_the_chay=KHONG | ly_do=%s | variant=%s | quarantine=%s | sha_truoc=%s%s"
            % (p, e, r.get("variant"), qpath or "KHONG", sha, extra)
        )
    return events, cnt


def process_file_worker(
    task: tuple[
        str,
        tuple[bool, bool, bool, str, str | None, int],
    ],
) -> tuple[list[tuple[str, str]], dict[str, int]]:
    p, cfg = task
    try:
        return process_file_entry(p, *cfg)
    except Exception as e:
        return (
            [
                (
                    "report",
                    "[THAT BAI] %s | co_the_chay=KHONG | ly_do=loi xu ly: %s | variant=- | quarantine=KHONG | sha_truoc=-"
                    % (p, e),
                )
            ],
            {"seen": 1, "err": 1},
        )


def default_workers() -> int:
    return max(1, min(4, os.cpu_count() or 1))


def parse_args(
    argv: list[str],
) -> tuple[bool, bool, bool, str | None, list[str]] | None:
    extract_only = False
    report_only = False
    dump_all = False
    dest_opt: str | None = None
    source_args: list[str] = []
    i = 0
    while i < len(argv):
        a = argv[i]
        if a in ("--extract-unknown-only", "--report-only", "--extract_all"):
            if a == "--extract-unknown-only":
                if extract_only:
                    return None
                extract_only = True
            elif a == "--report-only":
                if report_only:
                    return None
                report_only = True
            else:
                if dump_all:
                    return None
                dump_all = True
            i += 1
            continue
        if a in ("--quarantine", "--path"):
            if i + 1 >= len(argv):
                return None
            val = argv[i + 1]
            if not val or val.startswith("--"):
                return None
            if a == "--quarantine":
                if dest_opt is not None:
                    return None
                dest_opt = val
            else:
                source_args.append(val)
            i += 2
            continue
        if a.startswith("--quarantine="):
            val = a[len("--quarantine=") :]
            if not val or dest_opt is not None:
                return None
            dest_opt = val
            i += 1
            continue
        if a.startswith("--path="):
            val = a[len("--path=") :]
            if not val:
                return None
            source_args.append(val)
            i += 1
            continue
        return None
    modes = int(extract_only) + int(report_only) + int(dump_all)
    if modes > 1:
        return None
    if report_only and dest_opt is not None:
        return None
    if (extract_only or dump_all) and dest_opt is None:
        return None
    return extract_only, report_only, dump_all, dest_opt, source_args


def print_usage(stream: Any = None) -> None:
    if stream is None:
        stream = sys.stdout
    exe = os.path.basename(sys.argv[0])
    print(
        f"""MTB Expiros In-EXE Cleaner v{APP_VERSION}

Cach dung:
  {exe} [--path <folder_hoac_file>]... [--quarantine <thu_muc>]
  {exe} --report-only [--path <folder_hoac_file>]...
  {exe} --extract-unknown-only [--path <folder_hoac_file>]... --quarantine <thu_muc>
  {exe} --extract_all [--path <folder_hoac_file>]... --quarantine <thu_muc>
  {exe} -h | --help

Che do:
  (mac dinh)        Quet va khu file nhiem tai cho. Khong tao file .infected neu
                    khong co --quarantine; co --quarantine thi backup ban goc
                    .infected vao thu muc do. rescue_report_*.txt va
                    suspicious_*.txt luon duoc ghi canh EXE.
  --report-only     Chi quet, ghi report_only_*.txt va suspicious_*.txt canh EXE;
                    khong khu, khong copy file nhiem, khong nhan --quarantine.
  --extract-unknown-only
                    Chi quet va copy "mau la" vao thu muc --quarantine (bat buoc):
                    file verdict=suspect hoac file nhiem ma tool khong khu duoc
                    (khu thu nghiem trong bo nho that bai), giu ten goc, khong khu
                    nguon; extract_report_*.txt va suspicious_*.txt ghi vao thu muc dich.
  --extract_all     Copy moi file PE hop le (.exe/.dll/.scr/.ocx/.cpl, ke ca
                    System32) vao thu muc --quarantine (bat buoc), khong khu,
                    khong loc theo detection; dump_all_*.txt va suspicious_*.txt
                    ghi canh EXE.

Cac che do --report-only, --extract-unknown-only, --extract_all loai tru nhau.

Tuy chon:
  --path, --path=<folder_hoac_file>
                    Nguon quet (folder hoac file), lap lai duoc nhieu lan.
                    Khong truyen --path thi quet tat ca o dia co dinh/removable.
  --quarantine, --quarantine=<thu_muc>
                    Thu muc dich. Bat buoc voi --extract-unknown-only va --extract_all;
                    tuy chon voi che do mac dinh (backup .infected).
  -h, --help        In huong dan su dung nay roi thoat.

Vi du:
  {exe}
  {exe} --path "D:\\Downloads"
  {exe} --path "D:\\Downloads" --quarantine "E:\\MTB_Quarantine"
  {exe} --path "D:\\Downloads" --path "E:\\TaiLieu" --report-only
  {exe} --path "D:\\Downloads" --extract-unknown-only --quarantine "E:\\MTB_Samples"
  {exe} --path "C:\\Windows\\System32" --extract_all --quarantine "E:\\MTB_PE"
  {exe} --help

Exit code: 0 = hoan tat khong loi; 1 = con file khong doc duoc/that bai; 2 = sai tham so.
""",
        file=stream,
        flush=True,
    )


def main():
    raw_argv = sys.argv[1:]
    reconfigure_output()
    if any(a in ("-h", "--help", "/?") for a in raw_argv):
        print_usage(sys.stdout)
        return 0
    parsed = parse_args(raw_argv)
    if parsed is None:
        print_usage(sys.stderr)
        return 2
    extract_only, report_only, dump_all, dest_opt, source_args = parsed
    elevated_code = relaunch_elevated()
    if elevated_code is not None:
        return elevated_code
    enable_privileges()
    for source_arg in source_args:
        if not os.path.exists(source_arg):
            print("[!] Duong dan khong ton tai: %s" % source_arg, file=sys.stderr)
            return 2
    roots = list(source_args) if source_args else list_all_drives()
    if not roots:
        print("[!] Khong tim thay o dia nao de quet.", file=sys.stderr)
        return 2
    base_dir = output_base_dir()
    quarantine_dir = ""
    extract_dir: str | None = None
    exclude_dirs: list[str] = []
    if extract_only or dump_all:
        if dest_opt is None:
            print_usage(sys.stderr)
            return 2
        extract_dir = dest_opt
        if os.path.isfile(extract_dir):
            print(
                "[!] Thu muc dich dang la mot file: %s" % extract_dir,
                file=sys.stderr,
            )
            return 2
        dst_real = os.path.normcase(os.path.realpath(extract_dir))
        for source_arg in source_args:
            if not os.path.isdir(source_arg):
                continue
            src_real = os.path.normcase(os.path.realpath(source_arg))
            try:
                in_source = os.path.commonpath([src_real, dst_real]) == src_real
            except ValueError:
                in_source = False
            if in_source:
                print(
                    "[!] Thu muc dich khong duoc nam trong thu muc nguon: %s"
                    % extract_dir,
                    file=sys.stderr,
                )
                return 2
        try:
            os.makedirs(extract_dir, exist_ok=True)
        except Exception as e:
            print(
                "[!] Khong tao duoc thu muc dich: %s (%s)" % (extract_dir, e),
                file=sys.stderr,
            )
            return 2
        exclude_dirs.append(extract_dir)
        if extract_only:
            report_dir = extract_dir
            report_prefix = "extract_report"
            list_dir = extract_dir
        else:
            report_dir = base_dir
            report_prefix = "dump_all"
            list_dir = base_dir
    elif report_only:
        report_dir = base_dir
        report_prefix = "report_only"
        list_dir = base_dir
    else:
        report_dir = base_dir
        report_prefix = "rescue_report"
        list_dir = base_dir
        if dest_opt is not None:
            quarantine_dir = dest_opt
            if os.path.isfile(quarantine_dir):
                print(
                    "[!] Thu muc quarantine dang la mot file: %s" % quarantine_dir,
                    file=sys.stderr,
                )
                return 2
            try:
                os.makedirs(quarantine_dir, exist_ok=True)
            except Exception as e:
                print(
                    "[!] Khong tao duoc thu muc quarantine: %s (%s)"
                    % (quarantine_dir, e),
                    file=sys.stderr,
                )
                return 2
            exclude_dirs.append(quarantine_dir)
    max_bytes = MAX_FILE_MB * 1024 * 1024
    stamp = time.strftime("%Y%m%d_%H%M%S")
    report_path = unique_txt_path(report_dir, report_prefix, stamp)
    suspicious_path = unique_txt_path(list_dir, "suspicious", stamp)
    try:
        with open(report_path, "w", encoding="utf-8") as rf:
            if extract_only:
                rf.write("MTB/Expiros extract-unknown-only report\n")
                rf.write(
                    "Che do: chi trich xuat mau la (suspect hoac infected khong khu duoc), khong khu\n"
                )
                rf.write("Thu muc dich: %s\n" % extract_dir)
            elif dump_all:
                rf.write("MTB/Expiros extract_all report\n")
                rf.write(
                    "Che do: copy moi file PE hop le, khong khu, khong loc detection\n"
                )
                rf.write("Thu muc dich: %s\n" % extract_dir)
            elif report_only:
                rf.write("MTB/Expiros report-only report\n")
                rf.write(
                    "Che do: chi quet va bao cao, khong khu, khong copy file nhiem\n"
                )
            else:
                rf.write("MTB/Expiros rescue report\n")
                if quarantine_dir:
                    rf.write("Thu muc quarantine: %s\n" % quarantine_dir)
                else:
                    rf.write("Thu muc quarantine: KHONG (khong backup .infected)\n")
            rf.write("Thoi gian: %s\n" % time.strftime("%Y-%m-%d %H:%M:%S"))
            rf.write("Pham vi quet: %s\n\n" % ", ".join(roots))
    except Exception as e:
        print("[!] Khong tao duoc bao cao txt: %s" % e, file=sys.stderr, flush=True)
    suspicious_created = False

    def report_line(msg: str) -> None:
        print(msg, flush=True)
        try:
            with open(report_path, "a", encoding="utf-8") as rf:
                rf.write(msg + "\n")
        except Exception as e:
            print("[!] Khong ghi duoc bao cao: %s" % e, file=sys.stderr, flush=True)

    def suspicious_line(line: str) -> None:
        nonlocal suspicious_created
        print("[?] SUSPECT: %s" % line, flush=True)
        try:
            with open(report_path, "a", encoding="utf-8") as rf:
                rf.write("[NGHI VAN] %s\n" % line)
        except Exception as e:
            print("[!] Khong ghi duoc bao cao: %s" % e, file=sys.stderr, flush=True)
        try:
            if not suspicious_created:
                with open(suspicious_path, "w", encoding="utf-8") as sf:
                    sf.write("Danh sach file nghi van (verdict=suspect)\n")
                    sf.write("Thoi gian: %s\n" % time.strftime("%Y-%m-%d %H:%M:%S"))
                    sf.write("Pham vi quet: %s\n\n" % ", ".join(roots))
                    sf.write(line + "\n")
                suspicious_created = True
            else:
                with open(suspicious_path, "a", encoding="utf-8") as sf:
                    sf.write(line + "\n")
        except Exception as e:
            print(
                "[!] Khong ghi duoc danh sach nghi van: %s" % e,
                file=sys.stderr,
                flush=True,
            )

    cnt: dict[str, int] = {}

    def apply_result(events: list[tuple[str, str]], counts: dict[str, int]) -> None:
        for k, v in counts.items():
            cnt[k] = cnt.get(k, 0) + v
        for kind, text in events:
            if kind == "report":
                report_line(text)
            elif kind == "print":
                print(text, flush=True)
            else:
                suspicious_line(text)

    walk_errors: list[tuple[str, str]] = []
    t0 = time.time()
    scan_exts = DEFAULT_EXTS
    cfg = (extract_only, report_only, dump_all, quarantine_dir, extract_dir, max_bytes)
    files_iter = iter_files(roots, scan_exts, exclude_dirs, walk_errors)
    workers = default_workers()
    pref: list[str] = []
    for _ in range(8):
        try:
            pref.append(next(files_iter))
        except StopIteration:
            break
    if len(pref) >= 8 and workers > 1:
        chain_it = itertools.chain(pref, files_iter)
        pending: deque[tuple[concurrent.futures.Future, str]] = deque()
        exec_pool: concurrent.futures.ProcessPoolExecutor | None = None
        parallel_done = False
        max_pending = max(8, workers * 4)

        def refill(pool_now: concurrent.futures.ProcessPoolExecutor) -> None:
            while len(pending) < max_pending:
                try:
                    p = next(chain_it)
                except StopIteration:
                    break
                fut = pool_now.submit(process_file_worker, (p, cfg))
                pending.append((fut, p))

        try:
            exec_pool = concurrent.futures.ProcessPoolExecutor(
                max_workers=workers,
                mp_context=multiprocessing.get_context("spawn"),
            )
            refill(exec_pool)
            while pending:
                fut, _p = pending[0]
                if not fut.done():
                    concurrent.futures.wait([fut])
                events, counts = fut.result()
                pending.popleft()
                apply_result(events, counts)
                refill(exec_pool)
            parallel_done = True
        except Exception as e:
            print(
                "[!] da tien trinh loi (%s) - chuyen tuan tu" % e,
                file=sys.stderr,
                flush=True,
            )
            if exec_pool is not None:
                try:
                    exec_pool.shutdown(wait=True, cancel_futures=True)
                except Exception:
                    pass
                exec_pool = None
        finally:
            if exec_pool is not None:
                try:
                    exec_pool.shutdown(wait=True)
                except Exception:
                    pass
        if not parallel_done:
            leftover: list[str] = []
            for fut, p in pending:
                if fut.done() and not fut.cancelled():
                    try:
                        events, counts = fut.result()
                    except Exception:
                        leftover.append(p)
                    else:
                        apply_result(events, counts)
                else:
                    leftover.append(p)
            leftover.extend(chain_it)
            for p in leftover:
                events, counts = process_file_worker((p, cfg))
                apply_result(events, counts)
    else:
        for p in itertools.chain(pref, files_iter):
            events, counts = process_file_worker((p, cfg))
            apply_result(events, counts)
    for walk_path, walk_err in walk_errors:
        cnt["unread"] = cnt.get("unread", 0) + 1
        report_line("[KHONG TRUY CAP] %s | loi=%s" % (walk_path, walk_err))
    n_seen = cnt.get("seen", 0)
    n_read = cnt.get("read", 0)
    n_inf = cnt.get("inf", 0)
    n_clean = cnt.get("clean", 0)
    n_suspect = cnt.get("suspect", 0)
    n_skip_big = cnt.get("skip_big", 0)
    n_err = cnt.get("err", 0)
    n_run_ok = cnt.get("run_ok", 0)
    n_run_no = cnt.get("run_no", 0)
    n_extracted = cnt.get("extracted", 0)
    n_unread = cnt.get("unread", 0)
    n_uncleanable = cnt.get("uncleanable", 0)
    n_pe_valid = cnt.get("pe_valid", 0)
    n_dumped = cnt.get("dumped", 0)
    if extract_only:
        n_failed = n_uncleanable + n_suspect - n_extracted
        report_line(
            "\n[=] XONG sau %.1fs (che do chi trich xuat mau la, khong khu): gap=%d doc=%d nhiem=%d suspect=%d khong_khu_duoc=%d da_trich_xuat=%d that_bai=%d bo_qua_lon=%d khong_doc_duoc=%d loi=%d"
            % (
                time.time() - t0,
                n_seen,
                n_read,
                n_inf,
                n_suspect,
                n_uncleanable,
                n_extracted,
                n_failed,
                n_skip_big,
                n_unread,
                n_err,
            )
        )
    elif report_only:
        report_line(
            "\n[=] XONG sau %.1fs (che do chi bao cao, khong khu): gap=%d doc=%d nhiem=%d suspect=%d bo_qua_lon=%d khong_doc_duoc=%d loi=%d"
            % (
                time.time() - t0,
                n_seen,
                n_read,
                n_inf,
                n_suspect,
                n_skip_big,
                n_unread,
                n_err,
            )
        )
    elif dump_all:
        n_failed = n_pe_valid - n_dumped
        report_line(
            "\n[=] XONG sau %.1fs (che do extract_all, khong khu): gap=%d doc=%d pe_hop_le=%d da_copy=%d that_bai=%d nhiem=%d suspect=%d bo_qua_lon=%d khong_doc_duoc=%d loi=%d"
            % (
                time.time() - t0,
                n_seen,
                n_read,
                n_pe_valid,
                n_dumped,
                n_failed,
                n_inf,
                n_suspect,
                n_skip_big,
                n_unread,
                n_err,
            )
        )
    else:
        n_saved = n_clean
        n_failed = n_inf - n_clean
        report_line(
            "\n[=] XONG sau %.1fs: gap=%d doc=%d nhiem=%d thanh_cong=%d that_bai=%d co_the_chay_CO=%d co_the_chay_KHONG=%d suspect=%d bo_qua_lon=%d khong_doc_duoc=%d loi=%d"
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
                n_unread,
                n_err,
            )
        )
    print("[i] Bao cao txt: %s" % report_path, flush=True)
    if suspicious_created:
        print("[i] Danh sach nghi van txt: %s" % suspicious_path, flush=True)
    return 0 if n_err == 0 and n_unread == 0 else 1


if __name__ == "__main__":
    try:
        multiprocessing.freeze_support()
    except Exception:
        pass
    sys.exit(main())
