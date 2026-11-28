#!/usr/bin/env python3
"""
MTK 固件补丁离线门禁：二进制修改区间审计、RV32IM 内置反汇编核验与 pwnage 签名校验工具

用途：
  在刷入任何修改过的 mcupm / gpueb 镜像前执行最后一道防线检查：
  1. 核对文件字节数与原厂镜像严格一致；
  2. 列出主固件载荷内所有发生改动的连续字节区间，自动识别并拦截“误触文件尾部 .bss/校准区”高危行为；
  3. 对主代码区 (.text) 内每一段被修改/新增的指令执行反汇编（无外部工具链时自动启用内置 RV32IM 解码器，
     已装 riscv64-unknown-elf-objdump / llvm-objdump 时优先调用）；
  4. 调用 verify_mtk_image.py --all 核验所有子段均输出 Result: VALID。
"""

from __future__ import annotations

import argparse
import hashlib
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import List, Optional, Tuple

PART_MAGIC = 0x58881688
PART_HDR_FORMAT = "<II32sIIIIIIIIII"
DEFAULT_PWNAGE_CANDIDATES = [
    Path("/mnt/c/Users/Administrator/Downloads/pwnage24mtk-main/pwnage24mtk-main"),
    Path(r"C:\Users\Administrator\Downloads\pwnage24mtk-main\pwnage24mtk-main"),
    Path.cwd() / "pwnage24mtk-main",
]


def sign_extend(val: int, bits: int) -> int:
    mask = 1 << (bits - 1)
    return (val ^ mask) - mask


def parse_main_payload(blob: bytes) -> Tuple[str, int, int]:
    offset = 0
    while offset + 512 <= len(blob):
        hdr = struct.unpack_from(PART_HDR_FORMAT, blob, offset)
        if hdr[0] != PART_MAGIC:
            break
        dsize = hdr[1]
        name = hdr[2].split(b"\x00", 1)[0].decode("latin-1", errors="replace")
        hdr_sz = hdr[6] or 512
        align_sz = hdr[10] or 16
        data_off = offset + hdr_sz
        if "xfile" not in name.lower() and "cert" not in name.lower():
            if "gpueb" in name.lower() and struct.unpack_from("<I", blob, data_off)[0] == 0x58901690:
                ihdr = struct.unpack_from("<I", blob, data_off + 4)[0] or 0x18
                isz = struct.unpack_from("<I", blob, data_off + 8)[0] or (dsize - ihdr)
                return f"{name}:inner_00", data_off + ihdr, isz
            return name, data_off, dsize
        padded = (dsize + align_sz - 1) & ~(align_sz - 1)
        offset = data_off + padded
    raise ValueError("未能解析主固件载荷（缺少 0x58881688 镜像头）")


def find_diff_ranges(a: bytes, b: bytes, merge_gap: int = 4) -> List[Tuple[int, int]]:
    ranges: List[Tuple[int, int]] = []
    n = min(len(a), len(b))
    i = 0
    while i < n:
        if a[i] != b[i]:
            s = i
            while i < n and a[i] != b[i]:
                i += 1
            if ranges and s - ranges[-1][1] <= merge_gap:
                ranges[-1] = (ranges[-1][0], i)
            else:
                ranges.append((s, i))
        else:
            i += 1
    return ranges


def decode_rv32_word(pc: int, insn: int) -> str:
    op = insn & 0x7F
    rd = (insn >> 7) & 0x1F
    f3 = (insn >> 12) & 0x7
    rs1 = (insn >> 15) & 0x1F
    rs2 = (insn >> 20) & 0x1F
    f7 = (insn >> 25) & 0x7F

    if op == 0x37:
        return f"lui    x{rd}, {(insn >> 12) & 0xFFFFF:#x}"
    if op == 0x6F:
        imm = (
            (((insn >> 31) & 1) << 20)
            | (((insn >> 12) & 0xFF) << 12)
            | (((insn >> 20) & 1) << 11)
            | (((insn >> 21) & 0x3FF) << 1)
        )
        tgt = pc + sign_extend(imm, 21)
        return f"j      {tgt:#x}" if rd == 0 else f"jal    x{rd}, {tgt:#x}"
    if op == 0x63:
        imm = (
            (((insn >> 31) & 1) << 12)
            | (((insn >> 7) & 1) << 11)
            | (((insn >> 25) & 0x3F) << 5)
            | (((insn >> 8) & 0xF) << 1)
        )
        tgt = pc + sign_extend(imm, 13)
        mnem = {0: "beq", 1: "bne", 4: "blt", 5: "bge", 6: "bltu", 7: "bgeu"}.get(f3, f"b?{f3}")
        return f"{mnem:<6} x{rs1}, x{rs2}, {tgt:#x}"
    if op == 0x13:
        imm12 = sign_extend((insn >> 20) & 0xFFF, 12)
        if f3 == 0:
            if rd == 0 and rs1 == 0 and imm12 == 0:
                return "nop"
            if rs1 == 0:
                return f"li     x{rd}, {imm12}"
            return f"addi   x{rd}, x{rs1}, {imm12}"
        if f3 == 1:
            return f"slli   x{rd}, x{rs1}, {rs2}"
        if f3 == 5:
            return f"{'srai' if (f7 & 0x20) else 'srli':<6} x{rd}, x{rs1}, {rs2}"
        if f3 == 6:
            return f"ori    x{rd}, x{rs1}, {imm12}"
        if f3 == 7:
            return f"andi   x{rd}, x{rs1}, {imm12}"
    if op == 0x33:
        if f7 == 0x01 and f3 == 0:
            return f"mul    x{rd}, x{rs1}, x{rs2}"
        if f7 == 0x00 and f3 == 0:
            return f"add    x{rd}, x{rs1}, x{rs2}"
        if f7 == 0x20 and f3 == 0:
            return f"sub    x{rd}, x{rs1}, x{rs2}"
    if op == 0x03:
        imm12 = sign_extend((insn >> 20) & 0xFFF, 12)
        mnem = {0: "lb", 1: "lh", 2: "lw", 4: "lbu", 5: "lhu"}.get(f3, f"ld?{f3}")
        return f"{mnem:<6} x{rd}, {imm12}(x{rs1})"
    if op == 0x23:
        imm12 = sign_extend(((insn >> 25) << 5) | ((insn >> 7) & 0x1F), 12)
        mnem = {0: "sb", 1: "sh", 2: "sw"}.get(f3, f"st?{f3}")
        return f"{mnem:<6} x{rs2}, {imm12}(x{rs1})"
    return f".word  {insn:#010x}"


def disasm_slice(payload: bytes, start: int, end: int) -> str:
    objdump = shutil.which("riscv64-unknown-elf-objdump") or shutil.which("riscv64-linux-gnu-objdump")
    if objdump:
        with tempfile.TemporaryDirectory(prefix="mtk_dis_") as td:
            p = Path(td) / "pay.bin"
            p.write_bytes(payload)
            cmd = [
                objdump, "-D", "-b", "binary", "-m", "riscv:rv32", "-M", "numeric",
                f"--start-address={start:#x}", f"--stop-address={end:#x}", str(p),
            ]
            r = subprocess.run(cmd, capture_output=True, text=True)
            if r.returncode == 0 and r.stdout.strip():
                return "\n".join(line for line in r.stdout.splitlines() if ":" in line)

    lines: List[str] = []
    pc = start & ~1
    while pc < end:
        half = struct.unpack_from("<H", payload, pc)[0]
        if (half & 0x3) == 0x3 and pc + 4 <= len(payload):
            w = struct.unpack_from("<I", payload, pc)[0]
            lines.append(f"  {pc:06x}:  {w:08x}    {decode_rv32_word(pc, w)}")
            pc += 4
        else:
            asm = "c.nop" if half == 0x0001 else f".half  {half:#06x}"
            lines.append(f"  {pc:06x}:  {half:04x}        {asm}")
            pc += 2
    return "\n".join(lines)


def resolve_verify_py(explicit: Optional[str]) -> Optional[Path]:
    if explicit:
        p = Path(explicit) / "verify_mtk_image.py"
        return p if p.is_file() else None
    for d in DEFAULT_PWNAGE_CANDIDATES:
        p = d / "verify_mtk_image.py"
        if p.is_file():
            return p
    return None


def main() -> int:
    ap = argparse.ArgumentParser(description="MTK 固件补丁差异审计、RV32 反汇编核验与签名门禁")
    ap.add_argument("--orig", required=True, help="原厂备份镜像路径")
    ap.add_argument("--patched", required=True, help="待检改版镜像路径")
    ap.add_argument("--pwnage-dir", help="pwnage24mtk 目录路径（可选，自动搜索）")
    args = ap.parse_args()

    orig_p, pat_p = Path(args.orig), Path(args.patched)
    orig_b, pat_b = orig_p.read_bytes(), pat_p.read_bytes()

    print("================ MTK 固件补丁刷前安全门禁报告 ================")
    print(f"原厂镜像 : {orig_p.name} | {len(orig_b)} B | SHA256={hashlib.sha256(orig_b).hexdigest()[:16]}")
    print(f"待检镜像 : {pat_p.name} | {len(pat_b)} B | SHA256={hashlib.sha256(pat_b).hexdigest()[:16]}")

    ok = True
    if len(orig_b) != len(pat_b):
        print(f"[FAIL] 分区字节数不一致！原厂={len(orig_b)} B vs 待检={len(pat_b)} B")
        ok = False
    else:
        print(f"[PASS] 分区大小严格一致 ({len(pat_b)} B)")

    name, off_o, sz_o = parse_main_payload(orig_b)
    _, off_p, sz_p = parse_main_payload(pat_b)
    if off_o != off_p or sz_o != sz_p:
        print(f"[FAIL] 主载荷偏移/大小变动: ({off_o:#x},{sz_o}) -> ({off_p:#x},{sz_p})")
        return 1

    pay_o = orig_b[off_o : off_o + sz_o]
    pay_p = pat_b[off_p : off_p + sz_p]
    rodata_anchor = pay_o.find(b"l3ctl-commit-id", 0x8000)
    if rodata_anchor == -1:
        rodata_anchor = min(sz_o, 0x28000)

    diffs = find_diff_ranges(pay_o, pay_p)
    print(f"\n主载荷 [{name}] 共检测到 {len(diffs)} 处修改区间 (文件偏移 +{off_o:#x}):")
    for s, e in diffs:
        region = ".text 代码区" if e <= rodata_anchor else (".bss/尾部高危校准区 (!)" if s >= 0x56000 else ".rodata 常量表区")
        print(f"\n  * VMA {s:#07x} .. {e:#07x}  ({e - s} B)  [{region}]")
        if s >= 0x56000 and "mcupm" in name.lower():
            print("    [WARN/FAIL] 检测到写入 0x56000+ 尾部高危区！极可能踩踏 FLL/HBVC 校准缓存（如 0x57CDC）！")
            ok = False
        if e <= rodata_anchor:
            print(disasm_slice(pay_p, s, e))
        else:
            print(f"    原值: {pay_o[s:e].hex()}")
            print(f"    新值: {pay_p[s:e].hex()}")

    verify_py = resolve_verify_py(args.pwnage_dir)
    if verify_py is not None:
        r = subprocess.run([sys.executable, str(verify_py), "--all", str(pat_p)], capture_output=True, text=True)
        valid_cnt = r.stdout.count("Result: VALID")
        invalid_cnt = r.stdout.count("Result: INVALID")
        if r.returncode == 0 and valid_cnt > 0 and invalid_cnt == 0:
            print(f"\n[PASS] pwnage 验签通过: Result: VALID × {valid_cnt}, INVALID = 0")
        else:
            print(f"\n[FAIL] pwnage 验签失败 (VALID={valid_cnt}, INVALID={invalid_cnt}):\n{r.stdout}\n{r.stderr}")
            ok = False
    else:
        print("\n[INFO] 未指定/未找到 pwnage24mtk/verify_mtk_image.py，跳过外部验签步骤")

    print("==============================================================")
    print("最终门禁结论:", "ALL PASS — 可在授权后进入刷写与回读校验阶段" if ok else "BLOCKED — 存在阻断项，严禁刷机！")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
