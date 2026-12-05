#!/usr/bin/env python3
"""
MTK 全机型通用硬件闭环降压自动定位、5 段曲线缩放、去高温加压与 pwnage 打包工具

核心能力（零硬编码偏移，跨 SoC / 跨固件版本通用）：
1. 原生解析 MTK part_hdr_t (0x58881688) 与内层 PT (0x58901690) 容器，自动识别 MCUPM / GPUEB。
2. 基于 RV32IMC 指令流与数据特征自动定位：
   - MCUPM: 5 项 Brisket/FLL 裕量累加器 (accum_fn)、profile_builder、commit_fll/brisket、
            core_to_domain 拓扑表、Brisket MMIO 基址表、安全 .text 尾部 Code Cave、
            EEM 高温强制加压阈值表与加载指令、ptp3_ipi_handle 与共享 SRAM 窗口。
   - GPUEB: ROM 明文 20 字节 baseFC 四联硬件裕量表 (TOP_A / STK_A / TOP_B / STK_B)。
3. 自动按 domain_id 与 MMIO 步进拆解所有 CPU 簇与独立 CCI/DSU 域。
4. 支持四种 CPU 补丁能力（可自由组合）：
   - 静态分簇降压 (--set P0=75% --set CCI=87.5%)
   - 分簇 × 5 频段曲线降压 (--curve P0=24,24,23,24,25 --curve P7=24,24,23,24,25，seg0 顶频 -> seg4 低频)
   - 自动去除 EEM 高温强制加压 (--remove-hot-boost，保留 <25°C 低温冷启保护与 mcupm 温度墙)
   - 免重启在线调压接口 (--enable-ko-iface，注入 ptp3_ipi 0x245F 命令供配套内核驱动实时调压)
5. 原生接入 pwnage24mtk (sign_mtk_cert.py + verify_mtk_image.py)，严格校验溢出全零与精确分区对齐。
"""

from __future__ import annotations

import argparse
import dataclasses
import hashlib
import json
import re
import struct
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

PART_MAGIC = 0x58881688
PART_HDR_SIZE = 512
PART_HDR_FORMAT = "<II32sIIIIIIIIII"

DEFAULT_PWNAGE_CANDIDATES = [
    Path("/mnt/c/Users/Administrator/Downloads/pwnage24mtk-main/pwnage24mtk-main"),
    Path(r"C:\Users\Administrator\Downloads\pwnage24mtk-main\pwnage24mtk-main"),
    Path.cwd() / "pwnage24mtk-main",
]

UV_LIVE_MAGIC = 0x55563332       # 'UV32'
UV_IPI_CMD_LIVE = 0x245F         # Custom ptp3_ipi_handle command ID
UV_SRAM_OFFSET_FROM_WIN = 0x20   # Unused gap after 0x1C-byte PTP3 SRAM window


# ---------------------------------------------------------------------------
# RISC-V (RV32IMC) encoding & decoding helpers
# ---------------------------------------------------------------------------

def sign_extend(val: int, bits: int) -> int:
    mask = 1 << (bits - 1)
    return (val ^ mask) - mask


def dec_jal_target(pc: int, insn: int) -> Optional[int]:
    if (insn & 0x7F) != 0x6F:
        return None
    imm = (
        (((insn >> 31) & 0x1) << 20)
        | (((insn >> 12) & 0xFF) << 12)
        | (((insn >> 20) & 0x1) << 11)
        | (((insn >> 21) & 0x3FF) << 1)
    )
    return pc + sign_extend(imm, 21)


def dec_c_jal_target(pc: int, insn16: int) -> Optional[Tuple[str, int]]:
    op = insn16 & 0x3
    funct3 = (insn16 >> 13) & 0x7
    if op != 0x1 or funct3 not in (0x1, 0x5):
        return None
    imm = (
        (((insn16 >> 12) & 1) << 11)
        | (((insn16 >> 11) & 1) << 4)
        | (((insn16 >> 9) & 3) << 8)
        | (((insn16 >> 8) & 1) << 10)
        | (((insn16 >> 7) & 1) << 6)
        | (((insn16 >> 6) & 1) << 7)
        | (((insn16 >> 3) & 7) << 1)
        | (((insn16 >> 2) & 1) << 5)
    )
    kind = "c.jal" if funct3 == 0x1 else "c.j"
    return kind, pc + sign_extend(imm, 12)


def dec_lui(insn: int) -> Optional[Tuple[int, int]]:
    if (insn & 0x7F) != 0x37:
        return None
    return (insn >> 7) & 0x1F, insn & 0xFFFFF000


def dec_c_lui(insn16: int) -> Optional[Tuple[int, int]]:
    if (insn16 & 0x3) != 0x1 or ((insn16 >> 13) & 0x7) != 0x3:
        return None
    rd = (insn16 >> 7) & 0x1F
    if rd in (0, 2):
        return None
    imm6 = (((insn16 >> 12) & 1) << 5) | ((insn16 >> 2) & 0x1F)
    if imm6 == 0:
        return None
    return rd, (sign_extend(imm6, 6) << 12) & 0xFFFFFFFF


def dec_addi(insn: int) -> Optional[Tuple[int, int, int]]:
    if (insn & 0x7F) != 0x13 or ((insn >> 12) & 0x7) != 0x0:
        return None
    rd = (insn >> 7) & 0x1F
    rs1 = (insn >> 15) & 0x1F
    imm = sign_extend((insn >> 20) & 0xFFF, 12)
    return rd, rs1, imm


def dec_b_target(pc: int, insn: int) -> Optional[Tuple[int, int, int, int]]:
    if (insn & 0x7F) != 0x63:
        return None
    funct3 = (insn >> 12) & 0x7
    rs1 = (insn >> 15) & 0x1F
    rs2 = (insn >> 20) & 0x1F
    imm = (
        (((insn >> 31) & 1) << 12)
        | (((insn >> 7) & 1) << 11)
        | (((insn >> 25) & 0x3F) << 5)
        | (((insn >> 8) & 0xF) << 1)
    )
    return funct3, rs1, rs2, pc + sign_extend(imm, 13)


def enc_lui(rd: int, imm20: int) -> int:
    return ((imm20 & 0xFFFFF) << 12) | ((rd & 0x1F) << 7) | 0x37


def enc_addi(rd: int, rs1: int, imm12: int) -> int:
    return ((imm12 & 0xFFF) << 20) | ((rs1 & 0x1F) << 15) | ((rd & 0x1F) << 7) | 0x13


def enc_srli(rd: int, rs1: int, shamt: int) -> int:
    return ((shamt & 0x1F) << 20) | ((rs1 & 0x1F) << 15) | (0b101 << 12) | ((rd & 0x1F) << 7) | 0x13


def enc_slli(rd: int, rs1: int, shamt: int) -> int:
    return ((shamt & 0x1F) << 20) | ((rs1 & 0x1F) << 15) | (0b001 << 12) | ((rd & 0x1F) << 7) | 0x13


def enc_add(rd: int, rs1: int, rs2: int) -> int:
    return ((rs2 & 0x1F) << 20) | ((rs1 & 0x1F) << 15) | ((rd & 0x1F) << 7) | 0x33


def enc_mul(rd: int, rs1: int, rs2: int) -> int:
    return (0b0000001 << 25) | ((rs2 & 0x1F) << 20) | ((rs1 & 0x1F) << 15) | ((rd & 0x1F) << 7) | 0x33


def enc_lw(rd: int, rs1: int, imm12: int) -> int:
    return ((imm12 & 0xFFF) << 20) | ((rs1 & 0x1F) << 15) | (0b010 << 12) | ((rd & 0x1F) << 7) | 0x03


def enc_lbu(rd: int, rs1: int, imm12: int) -> int:
    return ((imm12 & 0xFFF) << 20) | ((rs1 & 0x1F) << 15) | (0b100 << 12) | ((rd & 0x1F) << 7) | 0x03


def enc_sw(rs2: int, rs1: int, imm12: int) -> int:
    imm = imm12 & 0xFFF
    return (((imm >> 5) & 0x7F) << 25) | ((rs2 & 0x1F) << 20) | ((rs1 & 0x1F) << 15) | (0b010 << 12) | ((imm & 0x1F) << 7) | 0x23


def enc_sb(rs2: int, rs1: int, imm12: int) -> int:
    imm = imm12 & 0xFFF
    return (((imm >> 5) & 0x7F) << 25) | ((rs2 & 0x1F) << 20) | ((rs1 & 0x1F) << 15) | (0b000 << 12) | ((imm & 0x1F) << 7) | 0x23


def enc_b(funct3: int, rs1: int, rs2: int, off: int) -> int:
    if off % 2 != 0 or not (-4096 <= off <= 4094):
        raise ValueError(f"Branch offset out of range: {off}")
    return (
        (((off >> 12) & 1) << 31)
        | (((off >> 5) & 0x3F) << 25)
        | ((rs2 & 0x1F) << 20)
        | ((rs1 & 0x1F) << 15)
        | ((funct3 & 0x7) << 12)
        | (((off >> 1) & 0xF) << 8)
        | (((off >> 11) & 1) << 7)
        | 0x63
    )


def enc_jal(rd: int, off: int) -> int:
    if off % 2 != 0 or not (-(1 << 20) <= off <= (1 << 20) - 2):
        raise ValueError(f"JAL offset out of range: {off}")
    return (
        (((off >> 20) & 1) << 31)
        | (((off >> 1) & 0x3FF) << 21)
        | (((off >> 11) & 1) << 20)
        | (((off >> 12) & 0xFF) << 12)
        | ((rd & 0x1F) << 7)
        | 0x6F
    )


def split_hi_lo(val32: int) -> Tuple[int, int]:
    val32 &= 0xFFFFFFFF
    lo = sign_extend(val32 & 0xFFF, 12)
    hi = ((val32 - lo) >> 12) & 0xFFFFF
    return hi, lo


def emit_li32(buf: bytearray, rd: int, val32: int) -> None:
    hi, lo = split_hi_lo(val32)
    buf += struct.pack("<I", enc_lui(rd, hi))
    if lo != 0:
        buf += struct.pack("<I", enc_addi(rd, rd, lo))


# ---------------------------------------------------------------------------
# MTK part_hdr_t (MKIMG) container parser
# ---------------------------------------------------------------------------

@dataclasses.dataclass
class MtkSubImage:
    index: int
    hdr_offset: int
    data_offset: int
    dsize: int
    padded_size: int
    align_sz: int
    name: str
    img_type: int
    next_offset: int


def roundup(val: int, align: int) -> int:
    if align <= 0:
        return val
    return (val + align - 1) & ~(align - 1)


def parse_mtk_part_image(blob: bytes) -> List[MtkSubImage]:
    subs: List[MtkSubImage] = []
    offset = 0
    idx = 0
    total = len(blob)
    while offset + PART_HDR_SIZE <= total:
        hdr_vals = struct.unpack_from(PART_HDR_FORMAT, blob, offset)
        if hdr_vals[0] != PART_MAGIC:
            break
        dsize = hdr_vals[1]
        name = hdr_vals[2].split(b"\x00", 1)[0].decode("latin-1", errors="replace")
        hdr_sz = hdr_vals[6] or PART_HDR_SIZE
        img_type = hdr_vals[8]
        align_sz = hdr_vals[10] or 16
        padded = roundup(dsize, align_sz)
        data_off = offset + hdr_sz
        next_off = data_off + padded
        subs.append(
            MtkSubImage(
                index=idx,
                hdr_offset=offset,
                data_offset=data_off,
                dsize=dsize,
                padded_size=padded,
                align_sz=align_sz,
                name=name,
                img_type=img_type,
                next_offset=next_off,
            )
        )
        idx += 1
        offset = next_off
    if not subs:
        raise ValueError("未检测到有效 MTK PART_MAGIC (0x58881688) 镜像头")
    return subs


def detect_firmware_kind(subs: Sequence[MtkSubImage]) -> Tuple[str, MtkSubImage]:
    mcupm_candidates: List[MtkSubImage] = []
    for sub in subs:
        low = sub.name.lower()
        if "xfile" in low or "_xf_" in low or "cert" in low:
            continue
        if "mcupm" in low:
            mcupm_candidates.append(sub)
        elif "gpueb" in low:
            return "gpueb", sub
    if mcupm_candidates:
        # 多核 mcupm v3 容器同时包含 _slv0 与 _mst 时，DVFS/EEM 主控逻辑位于 _mst
        for sub in mcupm_candidates:
            if "_mst" in sub.name.lower():
                return "mcupm", sub
        return "mcupm", mcupm_candidates[0]
    raise ValueError(f"无法从子镜像名称识别固件类型: {[s.name for s in subs]}")


# ---------------------------------------------------------------------------
# Generic RV33 feature scanning helpers
# ---------------------------------------------------------------------------

def collect_lui_addi_targets(code: bytes, start: int, end: int) -> List[Tuple[int, int, int]]:
    results: List[Tuple[int, int, int]] = []
    lui_map: Dict[int, Tuple[int, int]] = {}
    pc = start
    limit = min(end, len(code) - 2)
    while pc < limit:
        half = struct.unpack_from("<H", code, pc)[0]
        if (half & 0x3) == 0x3:
            if pc + 4 > len(code):
                break
            insn = struct.unpack_from("<I", code, pc)[0]
            lui = dec_lui(insn)
            if lui is not None:
                rd, imm = lui
                lui_map[rd] = (imm, pc)
            else:
                addi = dec_addi(insn)
                if addi is not None:
                    rd, rs1, imm = addi
                    if rs1 in lui_map and (pc - lui_map[rs1][1]) <= 0x40:
                        target = (lui_map[rs1][0] + imm) & 0xFFFFFFFF
                        results.append((pc, target, rd))
                        if rd != rs1:
                            lui_map.pop(rd, None)
                else:
                    opcode = insn & 0x7F
                    if opcode in (0x33, 0x03, 0x13, 0x17, 0x6F, 0x67):
                        rd = (insn >> 7) & 0x1F
                        lui_map.pop(rd, None)
            pc += 4
        else:
            clui = dec_c_lui(half)
            if clui is not None:
                rd, imm = clui
                lui_map[rd] = (imm, pc)
            elif (half & 0xF003) == 0x8002:
                rd = (half >> 7) & 0x1F
                rs2 = (half >> 2) & 0x1F
                if rd != 0 and rs2 != 0:
                    if rs2 in lui_map:
                        lui_map[rd] = (lui_map[rs2][0], pc)
                    else:
                        lui_map.pop(rd, None)
            pc += 2
    return results


def find_jal_callers(code: bytes, target_pc: int, code_end: int) -> List[int]:
    callers: List[int] = []
    pc = 0
    limit = min(code_end, len(code) - 2)
    while pc < limit:
        half = struct.unpack_from("<H", code, pc)[0]
        if (half & 0x3) == 0x3:
            if pc + 4 > len(code):
                break
            insn = struct.unpack_from("<I", code, pc)[0]
            if (insn & 0x7F) == 0x6F and ((insn >> 7) & 0x1F) == 1:
                if dec_jal_target(pc, insn) == target_pc:
                    callers.append(pc)
            pc += 4
        else:
            cj = dec_c_jal_target(pc, half)
            if cj is not None and cj[0] == "c.jal" and cj[1] == target_pc:
                callers.append(pc)
            pc += 2
    return callers


# ---------------------------------------------------------------------------
# MCUPM (CPU) full-auto feature locator, cluster extractor & EEM hot-boost locator
# ---------------------------------------------------------------------------

@dataclasses.dataclass
class ClusterInfo:
    domain_id: int
    kind: str               # "cpu" or "cci"
    label: str              # e.g. "P0(CPU0-3)", "CCI/DSU"
    cores: List[int]
    mmio_bases: List[int]


@dataclasses.dataclass
class McupmAnalysis:
    payload_offset: int
    payload_size: int
    payload_sha256: str
    text_end_estimate: int
    accum_fn_pc: int
    hook_pc: int
    epilogue_pc: int
    profile_builder_pc: int
    core_to_domain_table_pc: int
    mmio_table_pc: int
    commit_brisket_pc: int
    commit_fll_pc: int
    commit_extra_pc: Optional[int]
    code_cave_pc: int
    code_cave_size: int
    eem_temp_table_pc: Optional[int]
    eem_temp_thresholds: Optional[List[int]]
    eem_hot_lbu_pc: Optional[int]
    eem_hot_lbu_rd: Optional[int]
    ptp3_dispatch_pc: Optional[int]
    ptp3_default_zero_pc: Optional[int]
    ptp3_epilogue_pc: Optional[int]
    ptp3_sram_win_pc: Optional[int]
    live_state_sram_pc: Optional[int]
    total_entries: int
    core_to_domain: List[int]
    mmio_bases: List[int]
    clusters: List[ClusterInfo]


def estimate_mcupm_text_end(payload: bytes) -> Tuple[int, int, int]:
    markers = [b"l3ctl-commit-id", b"l3ctl-change-id", b"ptp3_ipi_handle", b"MCUPM"]
    rodata_start = None
    for mk in markers:
        idx = payload.find(mk, 0x8000)
        if idx != -1:
            rodata_start = idx
            break
    if rodata_start is None:
        rodata_start = min(len(payload), 0x30000)

    search_end = rodata_start
    while search_end > 0x4000 and payload[search_end - 1] == 0:
        search_end -= 1
    zero_start, zero_end = search_end, rodata_start

    if zero_end - zero_start >= 192:
        cave_pc = (zero_start + 7) & ~3
        cave_size = (zero_end & ~3) - cave_pc
        if cave_size >= 160:
            return rodata_start, cave_pc, cave_size

    best_start, best_len = 0, 0
    i = 0x8000
    while i < rodata_start:
        if payload[i] == 0:
            j = i
            while j < rodata_start and payload[j] == 0:
                j += 1
            if j - i > best_len:
                best_start, best_len = i, j - i
            i = j
        else:
            i += 1
    if best_len < 160:
        raise RuntimeError(f"在 .text 区间 [0x8000..{rodata_start:#x}] 未找到 >=160B 的安全 Code Cave")
    cave_pc = (best_start + 7) & ~3
    cave_size = ((best_start + best_len) & ~3) - cave_pc
    return rodata_start, cave_pc, cave_size


def locate_mcupm_accum_fn(payload: bytes, text_end: int) -> Tuple[int, int, int]:
    pat_mv = bytes([0x22, 0x85, 0xA6, 0x85])
    pat_add19 = struct.pack("<I", 0x00A909B3)
    pat_sub19_mv = struct.pack("<I", 0x40A989B3) + bytes([0x4E, 0x85])

    hits: List[Tuple[int, int, int]] = []
    pos = 0
    while True:
        idx = payload.find(pat_add19, pos, text_end)
        if idx == -1:
            break
        pos = idx + 2
        if payload[max(0, idx - 0x40):idx].count(pat_mv) < 3:
            continue
        tail_idx = payload.find(pat_sub19_mv, idx, min(text_end, idx + 0x60))
        if tail_idx == -1:
            continue
        hook_pc = tail_idx + len(pat_sub19_mv)
        tail_insn = struct.unpack_from("<I", payload, hook_pc)[0]
        if (tail_insn & 0x7F) != 0x6F or ((tail_insn >> 7) & 0x1F) != 0:
            continue
        epilogue_pc = dec_jal_target(hook_pc, tail_insn)
        if epilogue_pc is None:
            continue
        accum_pc = None
        for back in range(idx - 0x20, max(0, idx - 0x50), -2):
            insn = struct.unpack_from("<I", payload, back)[0]
            if (insn & 0x7F) == 0x6F and ((insn >> 7) & 0x1F) == 5:
                accum_pc = back
                break
        if accum_pc is not None:
            hits.append((accum_pc, hook_pc, epilogue_pc))

    if len(hits) != 1:
        raise RuntimeError(
            f"5 项裕量累加器特征匹配异常 (命中 {len(hits)} 处，可能为 Gen-1 查表平台或新指令变体): "
            f"{[(hex(a), hex(h), hex(e)) for a, h, e in hits]}"
        )
    return hits[0]


def locate_mcupm_profile_and_tables(
    payload: bytes, text_end: int, accum_fn_pc: int
) -> Tuple[int, int, int, int, int, Optional[int], List[int], List[int]]:
    callers = find_jal_callers(payload, accum_fn_pc, text_end)
    if len(callers) < 5:
        raise RuntimeError(f"accum_fn ({accum_fn_pc:#x}) 调用点不足 5 处: {[hex(c) for c in callers]}")

    five_start = None
    for i in range(len(callers) - 4):
        if callers[i + 4] - callers[i] <= 0x50:
            five_start = callers[i]
            break
    if five_start is None:
        raise RuntimeError(f"未找到连续 5 次调用 accum_fn 的 profile_builder: {[hex(c) for c in callers]}")

    profile_builder_pc = None
    for back in range(five_start - 4, max(0, five_start - 0x140), -2):
        insn = struct.unpack_from("<I", payload, back)[0]
        if (insn & 0x7F) == 0x6F and ((insn >> 7) & 0x1F) == 5:
            profile_builder_pc = back
            break
    if profile_builder_pc is None:
        raise RuntimeError(f"未能从 {five_start:#x} 回溯到 profile_builder 入口")

    li_x12_116 = struct.pack("<I", enc_addi(12, 0, 116))
    commit_funcs: List[Tuple[int, int]] = []
    scan_s = profile_builder_pc + 0x100
    scan_e = min(text_end, profile_builder_pc + 0x600)
    pos = scan_s
    while True:
        idx = payload.find(li_x12_116, pos, scan_e)
        if idx == -1:
            break
        pos = idx + 4
        fn_pc = None
        for back in range(idx - 4, max(scan_s, idx - 0x14), -2):
            insn = struct.unpack_from("<I", payload, back)[0]
            if (insn & 0x7F) == 0x6F and ((insn >> 7) & 0x1F) == 5:
                fn_pc = back
                break
        if fn_pc is None:
            continue
        refs = collect_lui_addi_targets(payload, fn_pc, fn_pc + 0x30)
        mmio_tbl = None
        for _, tgt, _ in refs:
            if 0x20000 <= tgt < len(payload) - 40 and (tgt % 4) == 0:
                vals = struct.unpack_from("<4I", payload, tgt)
                if all(0x0C000000 <= v <= 0x1FFFFFFF for v in vals) and (vals[1] - vals[0] == 0x10000):
                    mmio_tbl = tgt
                    break
        if mmio_tbl is not None:
            commit_funcs.append((fn_pc, mmio_tbl))

    if len(commit_funcs) < 2:
        raise RuntimeError(f"未能定位 Brisket 提交函数与 MMIO 基址表 (命中 {len(commit_funcs)} 处)")

    commit_fll_pc, mmio_table_pc = commit_funcs[0]
    commit_brisket_pc = commit_funcs[1][0]
    commit_extra_pc = commit_funcs[2][0] if len(commit_funcs) >= 3 else None

    mmio_bases: List[int] = []
    first_base = struct.unpack_from("<I", payload, mmio_table_pc)[0]
    for k in range(16):
        v = struct.unpack_from("<I", payload, mmio_table_pc + k * 4)[0]
        if k == 0 or (v == first_base + k * 0x10000):
            mmio_bases.append(v)
        else:
            if (v & 0xFF000000) == (first_base & 0xFF000000) and (v & 0xFFF) == 0:
                mmio_bases.append(v)
            break
    total_entries = len(mmio_bases)

    pre_refs = collect_lui_addi_targets(payload, max(0, profile_builder_pc - 0x100), profile_builder_pc)
    core_to_domain_table_pc = None
    core_to_domain: List[int] = []
    for _, tgt, _ in pre_refs:
        if 0x20000 <= tgt < len(payload) - total_entries * 4 and (tgt % 4) == 0:
            arr = list(struct.unpack_from(f"<{total_entries}I", payload, tgt))
            if all(1 <= x <= 15 for x in arr) and len(set(arr)) >= 2:
                core_to_domain_table_pc = tgt
                core_to_domain = arr
                break

    if core_to_domain_table_pc is None:
        for off in range(mmio_table_pc + total_entries * 4, min(len(payload) - total_entries * 4, mmio_table_pc + 0x180), 4):
            arr = list(struct.unpack_from(f"<{total_entries}I", payload, off))
            if all(1 <= x <= 15 for x in arr) and len(set(arr)) >= 2:
                core_to_domain_table_pc = off
                core_to_domain = arr
                break

    if core_to_domain_table_pc is None:
        raise RuntimeError("未能自动定位 core_to_domain 簇映射表")

    return (
        profile_builder_pc,
        core_to_domain_table_pc,
        mmio_table_pc,
        commit_brisket_pc,
        commit_fll_pc,
        commit_extra_pc,
        core_to_domain,
        mmio_bases,
    )


def locate_mcupm_eem_hot_boost(
    payload: bytes, text_end: int
) -> Tuple[Optional[int], Optional[List[int]], Optional[int], Optional[int]]:
    """
    Zero-hardcode locator for EEM high-temp forced voltage boost:
      1. Finds 5-int32 descending m°C threshold array in .rodata (e.g. [105000, 95000, 85000, 25000, 18000]).
      2. Finds the temp-zone evaluation function referencing that table via LUI+ADDI.
      3. Inside [ref_pc .. ref_pc+0x100], locates the paired 32-bit `lbu rd, 0(rs1)` hot-zone offset loader.
    """
    candidates: List[Tuple[int, List[int]]] = []
    start_ro = text_end & ~3
    end_ro = len(payload) - 20
    for off in range(start_ro, end_ro, 4):
        t0, t1, t2, t3, t4 = struct.unpack_from("<5i", payload, off)
        if (
            95000 <= t0 <= 125000
            and 85000 <= t1 <= 110000
            and 75000 <= t2 <= 95000
            and 15000 <= t3 <= 35000
            and 5000 <= t4 <= 25000
            and (t0 > t1 > t2 > t3 > t4)
            and (t0 % 1000 == 0 and t1 % 1000 == 0 and t2 % 1000 == 0)
        ):
            candidates.append((off, [t0, t1, t2, t3, t4]))

    if not candidates:
        return None, None, None, None

    # Prefer exact standard MTK table [105000, 95000, 85000, 25000, 18000] if present
    chosen_off, chosen_vals = candidates[0]
    for off, vals in candidates:
        if vals == [105000, 95000, 85000, 25000, 18000]:
            chosen_off, chosen_vals = off, vals
            break

    # Locate referencing temp-zone function and its exact zone-offset `lbu rd, 0(rs1)`
    # Signature around target (verified on 32ddf5@0xaba2 & 722cff@0xab5e):
    #   addi x15, x10, 152 (0x09850793) -> custom branch 0x0008a467 -> lbu x5, 0(x16) -> lbu x11, 0(x15)
    refs = collect_lui_addi_targets(payload, 0, text_end)
    ref_pcs = [pc for pc, tgt, _ in refs if tgt == chosen_off]

    lbu_pc: Optional[int] = None
    lbu_rd: Optional[int] = None
    for rpc in ref_pcs:
        scan_end = min(text_end - 8, rpc + 0x100)
        p = rpc
        while p < scan_end:
            half = struct.unpack_from("<H", payload, p)[0]
            if (half & 0x3) == 0x3:
                insn = struct.unpack_from("<I", payload, p)[0]
                if (insn & 0xFFF0707F) == 0x00004003 and p >= rpc + 8:
                    prev_insn = struct.unpack_from("<I", payload, p - 4)[0]
                    nxt_insn = struct.unpack_from("<I", payload, p + 4)[0]
                    # Confirm preceded by zone-3 skip branch (0x0008a467) and followed by OPP lbu
                    if prev_insn == 0x0008A467 and (nxt_insn & 0xFFF0707F) == 0x00004003:
                        lbu_pc = p
                        lbu_rd = (insn >> 7) & 0x1F
                        break
                p += 4
            else:
                p += 2
        if lbu_pc is not None:
            break

    return chosen_off, chosen_vals, lbu_pc, lbu_rd


def locate_mcupm_ptp3_ipi(
    payload: bytes, text_end: int
) -> Tuple[Optional[int], Optional[int], Optional[int], Optional[int]]:
    pat_245c = struct.pack("<I", enc_addi(10, 10, 0x45C))
    pat_2459 = struct.pack("<I", enc_addi(10, 10, 0x459))
    pos = 0
    while True:
        idx = payload.find(pat_245c, pos, text_end)
        if idx == -1:
            return None, None, None, None
        pos = idx + 4
        if payload.find(pat_2459, max(0, idx - 0x20), idx) == -1:
            continue
        br_insn = struct.unpack_from("<I", payload, idx + 4)[0]
        dec_br = dec_b_target(idx + 4, br_insn)
        if dec_br is None or dec_br[0] != 0b001 or dec_br[1] != 9 or dec_br[2] != 10:
            continue
        default_zero_pc = dec_br[3]
        h0 = struct.unpack_from("<H", payload, default_zero_pc)[0]
        j_insn = struct.unpack_from("<I", payload, default_zero_pc + 2)[0]
        epi = dec_jal_target(default_zero_pc + 2, j_insn)
        if h0 != 0x4501 or epi is None:
            continue

        dispatch_pc = None
        for back in range(idx - 4, max(0, idx - 0x80), -2):
            insn = struct.unpack_from("<I", payload, back)[0]
            if (insn & 0x7F) == 0x6F and ((insn >> 7) & 0x1F) == 5:
                dispatch_pc = back
                break

        sram_win_pc = None
        refs = collect_lui_addi_targets(payload, default_zero_pc, min(text_end, default_zero_pc + 0xB0))
        for _, tgt, _ in refs:
            if 0x50000 <= tgt <= 0x6FFFF and (tgt & 0xF) == 0:
                sram_win_pc = tgt
                break
        return dispatch_pc, default_zero_pc, epi, sram_win_pc


def build_clusters(core_to_domain: Sequence[int], mmio_bases: Sequence[int]) -> List[ClusterInfo]:
    first_base = mmio_bases[0]
    cpu_groups: Dict[int, List[int]] = {}
    cci_entries: List[Tuple[int, int, int]] = []

    for idx, (dom, base) in enumerate(zip(core_to_domain, mmio_bases)):
        if (idx == 0) or (base == first_base + idx * 0x10000):
            cpu_groups.setdefault(dom, []).append(idx)
        else:
            cci_entries.append((idx, dom, base))

    clusters: List[ClusterInfo] = []
    for dom, cores in sorted(cpu_groups.items(), key=lambda kv: kv[1][0]):
        c0, c1 = cores[0], cores[-1]
        span = f"CPU{c0}" if c0 == c1 else f"CPU{c0}-{c1}"
        clusters.append(
            ClusterInfo(
                domain_id=dom,
                kind="cpu",
                label=f"P{c0}({span})",
                cores=cores,
                mmio_bases=[mmio_bases[c] for c in cores],
            )
        )
    for idx, dom, base in cci_entries:
        clusters.append(
            ClusterInfo(
                domain_id=dom,
                kind="cci",
                label="CCI/DSU",
                cores=[idx],
                mmio_bases=[base],
            )
        )
    return clusters


def analyze_mcupm(blob: bytes, sub: MtkSubImage) -> McupmAnalysis:
    payload = blob[sub.data_offset : sub.data_offset + sub.dsize]
    text_end, cave_pc, cave_size = estimate_mcupm_text_end(payload)
    accum_pc, hook_pc, epilogue_pc = locate_mcupm_accum_fn(payload, text_end)
    (
        profile_builder_pc,
        core_to_domain_table_pc,
        mmio_table_pc,
        commit_brisket_pc,
        commit_fll_pc,
        commit_extra_pc,
        core_to_domain,
        mmio_bases,
    ) = locate_mcupm_profile_and_tables(payload, text_end, accum_pc)
    eem_tbl_pc, eem_vals, eem_lbu_pc, eem_lbu_rd = locate_mcupm_eem_hot_boost(payload, text_end)
    dispatch_pc, default_zero_pc, ptp3_epi, sram_win_pc = locate_mcupm_ptp3_ipi(payload, text_end)
    live_sram = (sram_win_pc + UV_SRAM_OFFSET_FROM_WIN) if sram_win_pc is not None else None
    clusters = build_clusters(core_to_domain, mmio_bases)

    return McupmAnalysis(
        payload_offset=sub.data_offset,
        payload_size=sub.dsize,
        payload_sha256=hashlib.sha256(payload).hexdigest(),
        text_end_estimate=text_end,
        accum_fn_pc=accum_pc,
        hook_pc=hook_pc,
        epilogue_pc=epilogue_pc,
        profile_builder_pc=profile_builder_pc,
        core_to_domain_table_pc=core_to_domain_table_pc,
        mmio_table_pc=mmio_table_pc,
        commit_brisket_pc=commit_brisket_pc,
        commit_fll_pc=commit_fll_pc,
        commit_extra_pc=commit_extra_pc,
        code_cave_pc=cave_pc,
        code_cave_size=cave_size,
        eem_temp_table_pc=eem_tbl_pc,
        eem_temp_thresholds=eem_vals,
        eem_hot_lbu_pc=eem_lbu_pc,
        eem_hot_lbu_rd=eem_lbu_rd,
        ptp3_dispatch_pc=dispatch_pc,
        ptp3_default_zero_pc=default_zero_pc,
        ptp3_epilogue_pc=ptp3_epi,
        ptp3_sram_win_pc=sram_win_pc,
        live_state_sram_pc=live_sram,
        total_entries=len(mmio_bases),
        core_to_domain=core_to_domain,
        mmio_bases=mmio_bases,
        clusters=clusters,
    )


# ---------------------------------------------------------------------------
# GPUEB (GPU) full-auto baseFC locator
# ---------------------------------------------------------------------------

@dataclasses.dataclass
class GpuebAnalysis:
    part0_offset: int
    part0_size: int
    inner_offset_in_file: int
    inner_size: int
    inner_sha256: str
    basefc_fn_pc: int
    basefc_table_inner_pc: int
    basefc_table_file_off: int
    top_a: List[int]
    stk_a: List[int]
    top_b: List[int]
    stk_b: List[int]


def analyze_gpueb(blob: bytes, sub: MtkSubImage) -> GpuebAnalysis:
    part0 = blob[sub.data_offset : sub.data_offset + sub.dsize]
    magic0 = struct.unpack_from("<I", part0, 0)[0]
    if magic0 == 0x58901690:
        inner_hdr_sz = struct.unpack_from("<I", part0, 4)[0] or 0x18
        inner_sz = struct.unpack_from("<I", part0, 8)[0]
        if inner_hdr_sz >= len(part0):
            inner_hdr_sz = 0x18
        if inner_sz == 0 or inner_hdr_sz + inner_sz > len(part0):
            inner_sz = len(part0) - inner_hdr_sz
    else:
        inner_hdr_sz = 0
        inner_sz = len(part0)

    inner = part0[inner_hdr_sz : inner_hdr_sz + inner_sz]
    refs = collect_lui_addi_targets(inner, 0x1000, min(len(inner), 0x26000))

    found = None
    for i, (pc_i, addr_i, _) in enumerate(refs):
        if not (0x18000 <= addr_i < len(inner) - 20):
            continue
        win_addrs = set()
        for j in range(i, len(refs)):
            if refs[j][0] - pc_i > 0x140:
                break
            win_addrs.add(refs[j][1])
        if {addr_i, addr_i + 5, addr_i + 10, addr_i + 15}.issubset(win_addrs):
            tbl = list(inner[addr_i : addr_i + 20])
            t_a, s_a, t_b, s_b = tbl[0:5], tbl[5:10], tbl[10:15], tbl[15:20]
            def ok_row(r: List[int]) -> bool:
                return all(0 <= x <= 120 for x in r) and r[-1] >= r[0] and r[-1] > 0
            if all(ok_row(r) for r in (t_a, s_a, t_b, s_b)):
                found = (pc_i, addr_i, t_a, s_a, t_b, s_b)
                break

    if found is None:
        raise RuntimeError("未能在 GPUEB 镜像中自动定位 ROM baseFC 四联 5 字节裕量表")

    fn_pc, tbl_inner_pc, t_a, s_a, t_b, s_b = found
    inner_file_off = sub.data_offset + inner_hdr_sz
    return GpuebAnalysis(
        part0_offset=sub.data_offset,
        part0_size=sub.dsize,
        inner_offset_in_file=inner_file_off,
        inner_size=inner_sz,
        inner_sha256=hashlib.sha256(inner).hexdigest(),
        basefc_fn_pc=fn_pc,
        basefc_table_inner_pc=tbl_inner_pc,
        basefc_table_file_off=inner_file_off + tbl_inner_pc,
        top_a=t_a,
        stk_a=s_a,
        top_b=t_b,
        stk_b=s_b,
    )


# ---------------------------------------------------------------------------
# RV32 Hook Generators (Per-Domain × 5-Segment Curve + Live 0x245F KO Interface)
# ---------------------------------------------------------------------------

def build_static_curve_hook(
    cave_pc: int,
    epilogue_pc: int,
    domain_curves_32: Dict[int, Tuple[int, int, int, int, int]],
    max_size: int,
) -> bytes:
    """
    Universal per-domain × 5-segment (seg 0..4) efuse curve scaler at cave_pc.
    Input:  x8 = domain_id, x9 = seg (0=highest freq .. 4=lowest freq), x10 = signed raw margin
    Output: x10 = (x10 <= 0) ? 0 : ((x10 * k32[domain_id][seg]) >> 5)
    Any unconfigured domain defaults to 32/32 (100% stock).
    """
    for dom, segs in domain_curves_32.items():
        if len(segs) != 5 or any(not (0 <= k <= 32) for k in segs):
            raise ValueError(f"domain {dom} 的 5 段系数越界 (需 5 个 0..32 整数): {segs}")

    buf = bytearray()
    def pc() -> int:
        return cave_pc + len(buf)
    def emit(word: int) -> None:
        buf.extend(struct.pack("<I", word))

    # Negative/zero protection
    pos_bge = len(buf)
    emit(0)
    emit(enc_addi(10, 0, 0))
    emit(enc_jal(0, epilogue_pc - pc()))
    non_neg = pc()
    struct.pack_into("<I", buf, pos_bge, enc_b(0b101, 10, 0, non_neg - (cave_pc + pos_bge)))

    # Default scale = 32 (100% stock)
    emit(enc_addi(11, 0, 32))
    jmp_apply_positions: List[int] = []

    for dom, segs in sorted(domain_curves_32.items()):
        if all(k == 32 for k in segs):
            continue
        if len(set(segs)) == 1:
            # Uniform scale for all 5 segments (compact 12B)
            emit(enc_addi(12, 0, dom))
            emit(enc_b(0b001, 8, 12, 8))
            emit(enc_addi(11, 0, segs[0]))
        else:
            # Full 5-segment curve: set seg0 default, override only differing seg 1..4
            emit(enc_addi(12, 0, dom))
            pos_bne = len(buf)
            emit(0)
            emit(enc_addi(11, 0, segs[0]))
            for s in range(1, 5):
                if segs[s] != segs[0]:
                    emit(enc_addi(12, 0, s))
                    emit(enc_b(0b001, 9, 12, 8))
                    emit(enc_addi(11, 0, segs[s]))
            jmp_apply_positions.append(len(buf))
            emit(0)
            next_dom = pc()
            struct.pack_into("<I", buf, pos_bne, enc_b(0b001, 8, 12, next_dom - (cave_pc + pos_bne)))

    lbl_apply = pc()
    for pos in jmp_apply_positions:
        struct.pack_into("<I", buf, pos, enc_jal(0, lbl_apply - (cave_pc + pos)))

    emit(enc_mul(10, 10, 11))
    emit(enc_srli(10, 10, 5))
    emit(enc_jal(0, epilogue_pc - pc()))

    if len(buf) > max_size:
        raise RuntimeError(f"曲线补丁体积 ({len(buf)} B) 超出安全 Code Cave 容量 ({max_size} B)")
    return bytes(buf)


def build_live_ko_mcupm_bundle(
    info: McupmAnalysis,
    domain_scales_32: Dict[int, int],
) -> Tuple[bytes, int, int]:
    if info.ptp3_default_zero_pc is None or info.ptp3_epilogue_pc is None or info.live_state_sram_pc is None:
        raise RuntimeError("当前 MCUPM 固件未定位到 ptp3_ipi_handle / 共享窗口，无法注入在线 KO 接口")

    cave_base = info.code_cave_pc
    sram_base = info.live_state_sram_pc

    default_tbl = bytearray([32] * 16)
    for dom, k in domain_scales_32.items():
        if 0 <= dom < 16:
            if not (0 <= k <= 32):
                raise ValueError(f"domain {dom} 比例 {k} 越界 (0..32)")
            default_tbl[dom] = k

    buf = bytearray()
    def pc() -> int:
        return cave_base + len(buf)

    default_tbl_pc = cave_base
    buf += default_tbl

    accum_hook_pc = pc()
    pos_bge = len(buf)
    buf += b"\x00\x00\x00\x00"
    buf += struct.pack("<I", enc_addi(10, 0, 0))
    buf += struct.pack("<I", enc_jal(0, info.epilogue_pc - pc()))

    non_neg = pc()
    struct.pack_into("<I", buf, pos_bge, enc_b(0b101, 10, 0, non_neg - (cave_base + pos_bge)))

    buf += struct.pack("<I", enc_addi(11, 0, 32))
    buf += struct.pack("<I", enc_addi(12, 0, 16))
    pos_bgeu_oob = len(buf)
    buf += b"\x00\x00\x00\x00"

    emit_li32(buf, 12, sram_base)
    buf += struct.pack("<I", enc_lw(13, 12, 0))
    emit_li32(buf, 14, UV_LIVE_MAGIC)
    pos_bne_static = len(buf)
    buf += b"\x00\x00\x00\x00"

    buf += struct.pack("<I", enc_add(12, 12, 8))
    buf += struct.pack("<I", enc_lbu(11, 12, 4))
    pos_j_domul = len(buf)
    buf += b"\x00\x00\x00\x00"

    use_static_pc = pc()
    struct.pack_into("<I", buf, pos_bne_static, enc_b(0b001, 13, 14, use_static_pc - (cave_base + pos_bne_static)))
    emit_li32(buf, 12, default_tbl_pc)
    buf += struct.pack("<I", enc_add(12, 12, 8))
    buf += struct.pack("<I", enc_lbu(11, 12, 0))

    do_mul_pc = pc()
    struct.pack_into("<I", buf, pos_bgeu_oob, enc_b(0b111, 8, 12, do_mul_pc - (cave_base + pos_bgeu_oob)))
    struct.pack_into("<I", buf, pos_j_domul, enc_jal(0, do_mul_pc - (cave_base + pos_j_domul)))

    buf += struct.pack("<I", enc_mul(10, 10, 11))
    buf += struct.pack("<I", enc_srli(10, 10, 5))
    buf += struct.pack("<I", enc_jal(0, info.epilogue_pc - pc()))

    # Part 2: ipi_hook_pc (0x245F handler)
    ipi_hook_pc = pc()
    emit_li32(buf, 10, UV_IPI_CMD_LIVE)
    pos_bne_notours = len(buf)
    buf += b"\x00\x00\x00\x00"

    emit_li32(buf, 20, sram_base)
    emit_li32(buf, 21, UV_LIVE_MAGIC)
    buf += struct.pack("<I", enc_lw(10, 20, 0))
    pos_beq_inited = len(buf)
    buf += b"\x00\x00\x00\x00"

    emit_li32(buf, 11, default_tbl_pc)
    for woff in (0, 4, 8, 12):
        buf += struct.pack("<I", enc_lw(12, 11, woff))
        buf += struct.pack("<I", enc_sw(12, 20, 4 + woff))

    sram_ready_pc = pc()
    struct.pack_into("<I", buf, pos_beq_inited, enc_b(0b000, 10, 21, sram_ready_pc - (cave_base + pos_beq_inited)))

    pos_bne_sub0 = len(buf)
    buf += b"\x00\x00\x00\x00"
    buf += struct.pack("<I", enc_addi(11, 0, 0xFF))
    pos_bne_qinfo = len(buf)
    buf += b"\x00\x00\x00\x00"
    emit_li32(buf, 10, (info.total_entries << 16) | 0x3201)
    buf += struct.pack("<I", enc_jal(0, info.ptp3_epilogue_pc - pc()))

    query_dom_pc = pc()
    struct.pack_into("<I", buf, pos_bne_qinfo, enc_b(0b001, 19, 11, query_dom_pc - (cave_base + pos_bne_qinfo)))
    buf += struct.pack("<I", enc_addi(11, 0, 16))
    pos_bgeu_qbad = len(buf)
    buf += b"\x00\x00\x00\x00"
    buf += struct.pack("<I", enc_add(12, 20, 19))
    buf += struct.pack("<I", enc_lbu(10, 12, 4))
    buf += struct.pack("<I", enc_jal(0, info.ptp3_epilogue_pc - pc()))

    check_sub1_pc = pc()
    struct.pack_into("<I", buf, pos_bne_sub0, enc_b(0b001, 8, 0, check_sub1_pc - (cave_base + pos_bne_sub0)))
    buf += struct.pack("<I", enc_addi(11, 0, 1))
    pos_bne_sub1 = len(buf)
    buf += b"\x00\x00\x00\x00"
    buf += struct.pack("<I", enc_addi(11, 0, 16))
    pos_bgeu_sbad1 = len(buf)
    buf += b"\x00\x00\x00\x00"
    buf += struct.pack("<I", enc_addi(11, 0, 33))
    pos_bgeu_sbad2 = len(buf)
    buf += b"\x00\x00\x00\x00"
    buf += struct.pack("<I", enc_add(12, 20, 19))
    buf += struct.pack("<I", enc_sb(18, 12, 4))
    buf += struct.pack("<I", enc_sw(21, 20, 0))
    emit_li32(buf, 21, 0x10000)
    buf += struct.pack("<I", enc_slli(12, 19, 8))
    buf += struct.pack("<I", enc_add(21, 21, 12))
    buf += struct.pack("<I", enc_add(21, 21, 18))
    pos_j_reapply = len(buf)
    buf += b"\x00\x00\x00\x00"

    check_sub2_pc = pc()
    struct.pack_into("<I", buf, pos_bne_sub1, enc_b(0b001, 8, 11, check_sub2_pc - (cave_base + pos_bne_sub1)))
    buf += struct.pack("<I", enc_addi(11, 0, 2))
    pos_bne_sub2 = len(buf)
    buf += b"\x00\x00\x00\x00"
    buf += struct.pack("<I", enc_sw(0, 20, 0))
    emit_li32(buf, 21, 0x20000)
    pos_j_reapply2 = len(buf)
    buf += b"\x00\x00\x00\x00"

    check_sub3_pc = pc()
    struct.pack_into("<I", buf, pos_bne_sub2, enc_b(0b001, 8, 11, check_sub3_pc - (cave_base + pos_bne_sub2)))
    buf += struct.pack("<I", enc_addi(11, 0, 3))
    pos_bne_sub3 = len(buf)
    buf += b"\x00\x00\x00\x00"
    buf += struct.pack("<I", enc_addi(11, 0, info.total_entries))
    pos_bgeu_cbad = len(buf)
    buf += b"\x00\x00\x00\x00"
    emit_li32(buf, 12, info.core_to_domain_table_pc)
    buf += struct.pack("<I", enc_slli(11, 19, 2))
    buf += struct.pack("<I", enc_add(12, 12, 11))
    buf += struct.pack("<I", enc_lw(10, 12, 0))
    buf += struct.pack("<I", enc_jal(0, info.ptp3_epilogue_pc - pc()))

    reapply_pc = pc()
    struct.pack_into("<I", buf, pos_j_reapply, enc_jal(0, reapply_pc - (cave_base + pos_j_reapply)))
    struct.pack_into("<I", buf, pos_j_reapply2, enc_jal(0, reapply_pc - (cave_base + pos_j_reapply2)))
    buf += struct.pack("<I", enc_addi(22, 0, 0))
    loop_pc = pc()
    buf += struct.pack("<I", enc_addi(10, 22, 0))
    buf += struct.pack("<I", enc_jal(1, info.profile_builder_pc - pc()))
    buf += struct.pack("<I", enc_addi(10, 22, 0))
    buf += struct.pack("<I", enc_jal(1, info.commit_brisket_pc - pc()))
    buf += struct.pack("<I", enc_addi(22, 22, 1))
    buf += struct.pack("<I", enc_addi(11, 0, info.total_entries))
    buf += struct.pack("<I", enc_b(0b100, 22, 11, loop_pc - pc()))
    buf += struct.pack("<I", enc_addi(10, 21, 0))
    buf += struct.pack("<I", enc_jal(0, info.ptp3_epilogue_pc - pc()))

    ret_err_pc = pc()
    for p in (pos_bgeu_qbad, pos_bgeu_sbad1, pos_bgeu_sbad2, pos_bgeu_cbad):
        struct.pack_into("<I", buf, p, enc_b(0b111, 19 if p != pos_bgeu_sbad2 else 18, 11, ret_err_pc - (cave_base + p)))
    struct.pack_into("<I", buf, pos_bne_sub3, enc_b(0b001, 8, 11, ret_err_pc - (cave_base + pos_bne_sub3)))
    buf += struct.pack("<I", enc_addi(10, 0, -1))
    buf += struct.pack("<I", enc_jal(0, info.ptp3_epilogue_pc - pc()))

    ret_zero_pc = pc()
    struct.pack_into("<I", buf, pos_bne_notours, enc_b(0b001, 9, 10, ret_zero_pc - (cave_base + pos_bne_notours)))
    buf += struct.pack("<I", enc_addi(10, 0, 0))
    buf += struct.pack("<I", enc_jal(0, info.ptp3_epilogue_pc - pc()))

    if len(buf) > info.code_cave_size:
        raise RuntimeError(f"动态接口代码长度 ({len(buf)}B) 超过可用 Code Cave ({info.code_cave_size}B)")
    return bytes(buf), accum_hook_pc, ipi_hook_pc


# ---------------------------------------------------------------------------
# pwnage24mtk signing & verification integration
# ---------------------------------------------------------------------------

def resolve_pwnage_dir(explicit: Optional[str]) -> Path:
    if explicit:
        p = Path(explicit)
        if (p / "sign_mtk_cert.py").is_file() and (p / "verify_mtk_image.py").is_file():
            return p
        raise FileNotFoundError(f"指定 pwnage 目录缺少 sign_mtk_cert.py / verify_mtk_image.py: {p}")
    for cand in DEFAULT_PWNAGE_CANDIDATES:
        if (cand / "sign_mtk_cert.py").is_file() and (cand / "verify_mtk_image.py").is_file():
            return cand
    raise FileNotFoundError("未找到 pwnage24mtk 目录，请通过 --pwnage-dir 指定")


def sign_and_verify_with_pwnage(
    raw_data: bytes,
    out_path: Path,
    pwnage_dir: Path,
    expected_size: int,
    legacy: bool = False,
    keep_raw_size: bool = False,
) -> Tuple[int, str]:
    sign_py = pwnage_dir / "sign_mtk_cert.py"
    verify_py = pwnage_dir / "verify_mtk_image.py"

    out_path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="mtk_uv_pwnage_") as td:
        raw_path = Path(td) / "patched_raw.bin"
        raw_path.write_bytes(raw_data)
        cmd = [sys.executable, str(sign_py), "-w"]
        if legacy:
            cmd.append("--legacy")
        cmd.extend([str(raw_path), "-o", str(out_path)])
        res = subprocess.run(cmd, capture_output=True, text=True)
        if res.returncode != 0:
            raise RuntimeError(f"pwnage 签名失败:\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}")

    signed = out_path.read_bytes()
    if not keep_raw_size:
        if len(signed) > expected_size:
            overflow = signed[expected_size:]
            if any(b != 0 for b in overflow):
                raise RuntimeError(f"签名后超出原分区大小 {len(overflow)} B 且含非零字节，中止截断！")
            signed = signed[:expected_size]
            out_path.write_bytes(signed)
        elif len(signed) < expected_size:
            signed += b"\x00" * (expected_size - len(signed))
            out_path.write_bytes(signed)

    ver = subprocess.run([sys.executable, str(verify_py), "--all", str(out_path)], capture_output=True, text=True)
    valid_cnt = ver.stdout.count("Result: VALID")
    invalid_cnt = ver.stdout.count("Result: INVALID")
    if ver.returncode != 0 or valid_cnt == 0 or invalid_cnt > 0:
        raise RuntimeError(f"pwnage 验签未通过 (VALID={valid_cnt}, INVALID={invalid_cnt}):\n{ver.stdout}\n{ver.stderr}")
    return valid_cnt, hashlib.sha256(signed).hexdigest()


# ---------------------------------------------------------------------------
# Argument parsing & reporting
# ---------------------------------------------------------------------------

def build_alias_map(clusters: Sequence[ClusterInfo]) -> Dict[str, int]:
    alias: Dict[str, int] = {}
    for idx, cl in enumerate(clusters):
        alias[str(cl.domain_id)] = cl.domain_id
        alias[f"dom{cl.domain_id}"] = cl.domain_id
        alias[f"d{cl.domain_id}"] = cl.domain_id
        alias[f"c{idx}"] = cl.domain_id
        alias[cl.label.lower()] = cl.domain_id
        alias[cl.label.split("(", 1)[0].split("/", 1)[0].lower()] = cl.domain_id
        if cl.kind == "cci":
            alias["cci"] = cl.domain_id
            alias["dsu"] = cl.domain_id
            alias["l3"] = cl.domain_id
    return alias


def parse_scale32_value(raw: str) -> int:
    s = raw.strip()
    if s.endswith("%"):
        k = int(round(float(s[:-1].strip()) * 32.0 / 100.0))
    elif "/" in s:
        num, den = s.split("/", 1)
        k = int(round(float(num) * 32.0 / float(den)))
    else:
        val = float(s)
        k = int(round(val)) if val <= 32.0 else int(round(val * 32.0 / 100.0))
    if not (0 <= k <= 32):
        raise ValueError(f"无效比例值 '{raw}' -> {k}/32（有效范围 0..32 或 0%..100%）")
    return k


def parse_domain_map_args(items: Sequence[str], clusters: Sequence[ClusterInfo]) -> Dict[int, int]:
    alias = build_alias_map(clusters)
    result: Dict[int, int] = {}
    for entry in items:
        for token in re.split(r"[,\s]+", entry.strip()):
            if not token:
                continue
            if "=" not in token:
                raise ValueError(f"参数格式应为 键=值，如 P0=75% 或 dom1=24，收到: {token}")
            k_raw, v_raw = token.split("=", 1)
            key = k_raw.strip().lower()
            if key not in alias:
                raise ValueError(f"未知簇/域名称 '{k_raw}'，可用键: {sorted(set(alias.keys()))}")
            result[alias[key]] = parse_scale32_value(v_raw)
    return result


def parse_curve_args(items: Sequence[str], clusters: Sequence[ClusterInfo]) -> Dict[int, Tuple[int, int, int, int, int]]:
    alias = build_alias_map(clusters)
    result: Dict[int, Tuple[int, int, int, int, int]] = {}
    for entry in items:
        if "=" not in entry:
            raise ValueError(f"--curve 格式应为 簇=s0,s1,s2,s3,s4，例如 P7=24,24,23,24,25，收到: {entry}")
        k_raw, v_raw = entry.split("=", 1)
        key = k_raw.strip().lower()
        if key not in alias:
            raise ValueError(f"未知簇/域名称 '{k_raw}'，可用键: {sorted(set(alias.keys()))}")
        parts = [p.strip() for p in v_raw.split(",") if p.strip()]
        if len(parts) != 5:
            raise ValueError(f"--curve {k_raw} 需要精确 5 段 (seg0 顶频 -> seg4 低频)，实际收到 {len(parts)} 项: {v_raw}")
        vals = tuple(parse_scale32_value(p) for p in parts)
        result[alias[key]] = vals  # type: ignore[assignment]
    return result


def print_mcupm_report(info: McupmAnalysis) -> None:
    print("================ MCUPM (CPU) 全自动零硬编码侦察报告 ================")
    print(f"载荷偏移/大小 : {info.payload_offset:#x} / {info.payload_size} B (SHA256={info.payload_sha256[:16]})")
    print(f"5 项裕量累加器: {info.accum_fn_pc:#x}  (尾跳 hook={info.hook_pc:#x} -> epilogue={info.epilogue_pc:#x})")
    print(f"Profile 构建  : {info.profile_builder_pc:#x}")
    print(f"硬件提交函数  : FLL={info.commit_fll_pc:#x}, Brisket={info.commit_brisket_pc:#x}"
          + (f", Extra={info.commit_extra_pc:#x}" if info.commit_extra_pc else ""))
    print(f"核心拓扑表    : core_to_domain={info.core_to_domain_table_pc:#x} {info.core_to_domain}")
    print(f"MMIO 基址表   : mmio_bases={info.mmio_table_pc:#x} ({info.total_entries} 项)")
    print(f"安全 Code Cave: {info.code_cave_pc:#x} (可用 {info.code_cave_size} B, 位于 .text 尾 < {info.text_end_estimate:#x})")
    if info.eem_temp_table_pc is not None:
        lbu_info = f", lbu={info.eem_hot_lbu_pc:#x} (rd=x{info.eem_hot_lbu_rd})" if info.eem_hot_lbu_pc is not None else ""
        print(f"EEM 高温加压  : 阈值表={info.eem_temp_table_pc:#x} {info.eem_temp_thresholds}{lbu_info}")
    else:
        print("EEM 高温加压  : 未检测到标准 5 阈值表")
    if info.ptp3_dispatch_pc is not None:
        print(f"PTP3 在线 IPI : dispatch={info.ptp3_dispatch_pc:#x}, default={info.ptp3_default_zero_pc:#x}, "
              f"sram_win={info.ptp3_sram_win_pc:#x}, live_slot={info.live_state_sram_pc:#x}")
    else:
        print("PTP3 在线 IPI : 未检测到")
    print("\n自动拆分出的硬件调压域 / 簇:")
    for idx, cl in enumerate(info.clusters):
        mmio_str = f"{cl.mmio_bases[0]:#x}" if len(cl.mmio_bases) == 1 else f"{cl.mmio_bases[0]:#x}..{cl.mmio_bases[-1]:#x}"
        print(f"  [c{idx}] {cl.label:<12} | domain_id={cl.domain_id} | 核心索引={cl.cores} | MMIO={mmio_str}")
    print("====================================================================")


def print_gpueb_report(info: GpuebAnalysis) -> None:
    print("================ GPUEB (GPU) 全自动零硬编码侦察报告 ================")
    print(f"PART0 偏移/大小 : {info.part0_offset:#x} / {info.part0_size} B")
    print(f"inner_00 偏移   : {info.inner_offset_in_file:#x} / {info.inner_size} B (SHA256={info.inner_sha256[:16]})")
    print(f"baseFC 函数特征 : inner {info.basefc_fn_pc:#x}")
    print(f"baseFC 20B 表址 : inner {info.basefc_table_inner_pc:#x} (镜像文件偏移 {info.basefc_table_file_off:#x})")
    print(f"  TOP_A (5B)    : {info.top_a}")
    print(f"  STK_A (5B)    : {info.stk_a}")
    print(f"  TOP_B (5B)    : {info.top_b}")
    print(f"  STK_B (5B)    : {info.stk_b}")
    print("====================================================================")


def interactive_prompt_cpu(clusters: Sequence[ClusterInfo]) -> Dict[int, Tuple[int, int, int, int, int]]:
    print("\n请输入各簇裕量比例（支持单值如 24 / 75%，或 5 段曲线如 24,24,23,24,25；回车保持原厂 32/32）:")
    curves: Dict[int, Tuple[int, int, int, int, int]] = {}
    for cl in clusters:
        while True:
            ans = input(f"  {cl.label:<12} (domain_id={cl.domain_id}) [默认 32]: ").strip()
            if not ans:
                curves[cl.domain_id] = (32, 32, 32, 32, 32)
                break
            try:
                if "," in ans:
                    parts = [p.strip() for p in ans.split(",") if p.strip()]
                    if len(parts) != 5:
                        raise ValueError("5 段曲线必须提供 5 个值 (seg0 顶频 -> seg4 低频)")
                    curves[cl.domain_id] = tuple(parse_scale32_value(p) for p in parts)  # type: ignore[assignment]
                else:
                    k = parse_scale32_value(ans)
                    curves[cl.domain_id] = (k, k, k, k, k)
                print(f"    -> 已设 {curves[cl.domain_id]}/32")
                break
            except ValueError as exc:
                print(f"    输入错误: {exc}")
    return curves


def scale_gpu_row(row: Sequence[int], pct: float) -> List[int]:
    return [max(0, min(255, int(round(x * pct / 100.0)))) for x in row]


# ---------------------------------------------------------------------------
# CLI Entry
# ---------------------------------------------------------------------------

def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(
        description="MTK 全机型通用硬件闭环降压自动定位、5 段曲线缩放、去高温加压与 pwnage 打包工具"
    )
    ap.add_argument("image", help="输入原厂 mcupm / gpueb 分区镜像路径")
    ap.add_argument("-o", "--output", help="输出重签后的镜像路径")
    ap.add_argument("--inspect", action="store_true", help="仅侦察并打印特征定位与自动拆簇结果，不修改输出")
    ap.add_argument("--json-meta", help="将定位结果与补丁元信息导出到指定 JSON 文件")
    ap.add_argument("--pwnage-dir", help="pwnage24mtk-main 目录路径")
    ap.add_argument("--legacy", action="store_true", help="向 pwnage sign_mtk_cert.py 透传 --legacy（旧 libsec 机型）")
    ap.add_argument("--keep-raw-size", action="store_true", help="保留 pwnage 签名后的原始输出大小")

    # CPU options
    ap.add_argument("--set", action="append", default=[], help="CPU 分簇统一比例，如 --set P0=75%% --set CCI=28")
    ap.add_argument("--curve", action="append", default=[], help="CPU 分簇 5 段曲线 (seg0 顶频->seg4 低频)，如 --curve P7=24,24,23,24,25")
    ap.add_argument("--all", dest="cpu_all", help="CPU 全簇统一比例（如 87.5%% 或 28），可被 --set / --curve 覆盖")
    ap.add_argument("--remove-hot-boost", action="store_true", help="自动定位并安全去除 EEM 高温强制加压 (85/95/105°C -> 190/195/200°C)，完整保留 <25°C 低温冷启保护与 mcupm 温度墙")
    ap.add_argument("--remove-all-temp-boost", action="store_true", help="连同 <25°C 低温加压一并清零（额外将温补 lbu 改为 li rd, 0；仅限常温实验，日常推荐用 --remove-hot-boost）")
    ap.add_argument("--enable-ko-iface", action="store_true", help="注入 ptp3_ipi 0x245F 免重启在线调压接口（静态默认取各簇 seg0）")

    # GPU options
    ap.add_argument("--gpu-scale", help="GPU baseFC 整体缩放百分比（如 50%% 或 0%%）")
    ap.add_argument("--gpu-top", help="GPU TOP_A/TOP_B 缩放百分比（覆盖 --gpu-scale）")
    ap.add_argument("--gpu-stk", help="GPU STK_A/STK_B 缩放百分比（覆盖 --gpu-scale）")
    ap.add_argument("-i", "--interactive", action="store_true", help="交互式逐簇填值")

    args = ap.parse_args(argv)
    img_path = Path(args.image)
    if not img_path.is_file():
        print(f"错误: 找不到输入镜像 {img_path}", file=sys.stderr)
        return 2

    orig_blob = img_path.read_bytes()
    subs = parse_mtk_part_image(orig_blob)
    kind, main_sub = detect_firmware_kind(subs)

    if kind == "mcupm":
        info = analyze_mcupm(orig_blob, main_sub)
        print_mcupm_report(info)
        if args.inspect:
            if args.json_meta:
                Path(args.json_meta).write_text(json.dumps(dataclasses.asdict(info), indent=2, ensure_ascii=False), encoding="utf-8")
            return 0

        curves: Dict[int, Tuple[int, int, int, int, int]] = {cl.domain_id: (32, 32, 32, 32, 32) for cl in info.clusters}
        if args.cpu_all:
            k_all = parse_scale32_value(args.cpu_all)
            for cl in info.clusters:
                curves[cl.domain_id] = (k_all, k_all, k_all, k_all, k_all)
        if args.set:
            for dom, k in parse_domain_map_args(args.set, info.clusters).items():
                curves[dom] = (k, k, k, k, k)
        if args.curve:
            if args.enable_ko_iface:
                raise ValueError("--enable-ko-iface 在线接口模式使用单域查表，暂不与 --curve 混用（请用 --set 指定启动默认档）")
            curves.update(parse_curve_args(args.curve, info.clusters))
        if args.interactive or (not args.cpu_all and not args.set and not args.curve and not args.enable_ko_iface):
            curves = interactive_prompt_cpu(info.clusters)

        if not args.output:
            mode_tag = "动态KO接口" if args.enable_ko_iface else ("五段曲线" if args.curve else "静态分簇")
            parts = [f"{cl.label.split('(',1)[0].replace('/','_')}_{curves[cl.domain_id][0]}of32" for cl in info.clusters]
            out_path = img_path.with_name(f"{img_path.stem}_{mode_tag}_{'_'.join(parts)}.img")
        else:
            out_path = Path(args.output)

        patched = bytearray(orig_blob)
        p0 = info.payload_offset

        hot_boost_desc = "保留原厂"
        if args.remove_hot_boost or args.remove_all_temp_boost:
            if info.eem_temp_table_pc is None or info.eem_temp_thresholds is None:
                raise RuntimeError("未自动定位到标准 EEM 5 阈值温度表，中止温补修改以防误改")
            t3, t4 = info.eem_temp_thresholds[3], info.eem_temp_thresholds[4]
            patched[p0 + info.eem_temp_table_pc : p0 + info.eem_temp_table_pc + 20] = struct.pack(
                "<5i", 200000, 195000, 190000, t3, t4
            )
            if args.remove_all_temp_boost:
                if info.eem_hot_lbu_pc is None or info.eem_hot_lbu_rd is None:
                    raise RuntimeError("未精确定位到 EEM 温补 lbu 指令，中止 --remove-all-temp-boost")
                patched[p0 + info.eem_hot_lbu_pc : p0 + info.eem_hot_lbu_pc + 4] = struct.pack(
                    "<I", enc_addi(info.eem_hot_lbu_rd, 0, 0)
                )
                hot_boost_desc = f"全温区加压已清零 (阈值表@{info.eem_temp_table_pc:#x} + li x{info.eem_hot_lbu_rd},0@{info.eem_hot_lbu_pc:#x})"
            else:
                hot_boost_desc = f"仅去高温加压 (阈值表@{info.eem_temp_table_pc:#x} 改 200/195/190°C，完整保留低温冷启 {t3}/{t4})"

        if args.enable_ko_iface:
            scales = {dom: segs[0] for dom, segs in curves.items()}
            cave_bytes, accum_hook_pc, ipi_hook_pc = build_live_ko_mcupm_bundle(info, scales)
            patched[p0 + info.hook_pc : p0 + info.hook_pc + 4] = struct.pack("<I", enc_jal(0, accum_hook_pc - info.hook_pc))
            assert info.ptp3_default_zero_pc is not None
            patched[p0 + info.ptp3_default_zero_pc : p0 + info.ptp3_default_zero_pc + 6] = (
                struct.pack("<I", enc_jal(0, ipi_hook_pc - info.ptp3_default_zero_pc)) + bytes([0x01, 0x00])
            )
            patched[p0 + info.code_cave_pc : p0 + info.code_cave_pc + len(cave_bytes)] = cave_bytes
            mode_desc = f"动态 KO 接口版 (cmd={UV_IPI_CMD_LIVE:#x}, live_sram={info.live_state_sram_pc:#x}, cave={len(cave_bytes)}B)"
        else:
            hook_bytes = build_static_curve_hook(info.code_cave_pc, info.epilogue_pc, curves, info.code_cave_size)
            patched[p0 + info.hook_pc : p0 + info.hook_pc + 4] = struct.pack("<I", enc_jal(0, info.code_cave_pc - info.hook_pc))
            patched[p0 + info.code_cave_pc : p0 + info.code_cave_pc + len(hook_bytes)] = hook_bytes
            mode_desc = f"硬件闭环曲线降压版 (cave={len(hook_bytes)}B / {info.code_cave_size}B)"

        pwnage_dir = resolve_pwnage_dir(args.pwnage_dir)
        valid_cnt, sha = sign_and_verify_with_pwnage(
            bytes(patched), out_path, pwnage_dir, expected_size=len(orig_blob), legacy=args.legacy, keep_raw_size=args.keep_raw_size
        )

        print(f"\n[OK] 已生成并验签: {out_path}")
        print(f"  模式    : {mode_desc}")
        print(f"  高温加压: {hot_boost_desc}")
        print("  分簇曲线: " + " | ".join(
            f"{cl.label}={curves[cl.domain_id]}" if len(set(curves[cl.domain_id])) > 1 else f"{cl.label}={curves[cl.domain_id][0]}/32"
            for cl in info.clusters
        ))
        print(f"  验签结果: VALID ({valid_cnt} 段) | 大小={out_path.stat().st_size} B | SHA256={sha[:16]}")

        if args.json_meta:
            meta = dataclasses.asdict(info)
            meta["curves_32"] = {str(k): list(v) for k, v in curves.items()}
            meta["hot_boost_removed"] = bool(args.remove_hot_boost)
            meta["ko_iface_enabled"] = bool(args.enable_ko_iface)
            meta["output_path"] = str(out_path)
            meta["output_sha256"] = sha
            Path(args.json_meta).write_text(json.dumps(meta, indent=2, ensure_ascii=False), encoding="utf-8")
        return 0

    # GPUEB path
    ginfo = analyze_gpueb(orig_blob, main_sub)
    print_gpueb_report(ginfo)
    if args.inspect:
        if args.json_meta:
            Path(args.json_meta).write_text(json.dumps(dataclasses.asdict(ginfo), indent=2, ensure_ascii=False), encoding="utf-8")
        return 0

    def parse_pct(s: str) -> float:
        return float(s.strip().rstrip("%"))

    if args.interactive or (not args.gpu_scale and not args.gpu_top and not args.gpu_stk):
        top_pct = parse_pct(input("请输入 GPU TOP baseFC 保留百分比 (例如 50% 或 0%，默认 50%): ").strip() or "50%")
        stk_pct = parse_pct(input("请输入 GPU STK baseFC 保留百分比 (例如 50% 或 0%，默认同 TOP): ").strip() or f"{top_pct}")
    else:
        base_pct = parse_pct(args.gpu_scale) if args.gpu_scale is not None else 100.0
        top_pct = parse_pct(args.gpu_top) if args.gpu_top is not None else base_pct
        stk_pct = parse_pct(args.gpu_stk) if args.gpu_stk is not None else base_pct

    new_top_a = scale_gpu_row(ginfo.top_a, top_pct)
    new_stk_a = scale_gpu_row(ginfo.stk_a, stk_pct)
    new_top_b = scale_gpu_row(ginfo.top_b, top_pct)
    new_stk_b = scale_gpu_row(ginfo.stk_b, stk_pct)

    out_path = Path(args.output) if args.output else img_path.with_name(f"{img_path.stem}_HWLOOP_TOP{int(top_pct)}pct_STK{int(stk_pct)}pct.img")
    patched = bytearray(orig_blob)
    patched[ginfo.basefc_table_file_off : ginfo.basefc_table_file_off + 20] = bytes(new_top_a + new_stk_a + new_top_b + new_stk_b)

    pwnage_dir = resolve_pwnage_dir(args.pwnage_dir)
    valid_cnt, sha = sign_and_verify_with_pwnage(
        bytes(patched), out_path, pwnage_dir, expected_size=len(orig_blob), legacy=args.legacy, keep_raw_size=args.keep_raw_size
    )
    print(f"\n[OK] 已生成并验签: {out_path}")
    print(f"  新 TOP_A={new_top_a}  STK_A={new_stk_a}")
    print(f"  新 TOP_B={new_top_b}  STK_B={new_stk_b}")
    print(f"  验签结果: VALID ({valid_cnt} 段) | 大小={out_path.stat().st_size} B | SHA256={sha[:16]}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
