# MTK 全平台通用物理真降压与甜点超频技能包（`mtk-universal-oc-uv`）

> 一套面向 **联发科（MediaTek / MTK）全系芯片** 的底层固件逆向、硬件闭环（`HW_LOOP`）5 段曲线真降压、无过压甜点超频、免重启在线调压（`IPI + KO`）、离线反汇编核验与真机 `pstore` 崩溃排障的 **完整 Agent Skill + 超长教学 Prompt + 零硬编码自动化工具链**。

适用于天玑 `9400 / 9300+ / 9300 / 9200 / 9000 / 8400 / 8300 / 8200 / 8100` 及 `Helio G99 (MT6789)` 等跨代际 MTK 移动平台。

---

## 为什么需要这套体系？

很多人在新一代天玑旗舰（如天玑 9300/9300+/9400/8300/8400）上沿用老一代查表芯片的思路，结果反复陷入两类死胡同：
1. **账面假降压**：修改 Linux `opp-table`、`cpufreq_sugov_ext`、Energy Model、USRAM 或只看 `command3` 邮箱缓存，在 `HW_LOOP`（HBVC + FLL + Brisket + PMIF-P 直控）架构下，真实 PMIC 物理电压 **0 变化**。
2. **降频换降压**：只压低软件顶档电压或发大额 `cmd11` 负偏移压死 `HBVC vupper`，却不减小硬件 FLL/Brisket 内部安全裕量，导致电压看似降了，真实物理频率却被硬件闭环自动塌陷！

本技能包基于数百次 RV32IMC 反汇编与真机实测实锤，完整沉淀出 **不关闭硬件闭环、不硬编码死电压、100% 保留芯片出厂 efuse 体质曲线** 的通用正道：
- **CPU / CCI（`mcupm`）**：零硬编码自动定位 5 项硬件裕量累加器 `accum_fn(dom=x8, seg=x9)`、自动拆解任意核拓扑与独立 `CCI/DSU` 域、在安全 `.text` 尾部 Code Cave 注入 **分簇 × 5 频段（`seg 0` 顶频 → `seg 4` 低频）** `1/32` 乘法曲线缩放补丁；自动定位并安全去除 **EEM 高温强制加压**（`85/95/105°C`），同时**完整保留 `<25°C` 低温冷启保护与原厂 `mcupm` 温度墙**。
- **GPU（`gpueb`）**：零硬编码自动定位内层镜像 ROM 明文 20 字节四联 `baseFC` 硬件裕量表（`TOP_A / STK_A / TOP_B / STK_B`），保留 `HW_LOOP` 闭环直接线性缩减裕量，满载不掉频实降 `40~80 mV`。
- **免重启在线实时调压**：一键注入 `ptp3_ipi_handle` 自定义命令 `0x245F`，配合通用 Linux 内核驱动 `mtk_hwloop_uv_ctrl.c`，通过 `/sys/kernel/mtk_hwloop_uv/` 毫秒级实时调压并重刷硬件 Brisket 寄存器。

---

## 仓库结构

```text
mtk-universal-undervolt-skill/
├── README.md                                                  # 本说明文档
├── MTK全平台通用降压超频技能包_mtk-universal-oc-uv.zip            # 预打包即用 ZIP（解压即安装）
└── skills/
    └── mtk-universal-oc-uv/
        ├── SKILL.md                                           # 主 Skill：超长全维教学总纲与标准七步法 SOP
        ├── references/
        │   ├── 01_MTK双代际供电架构与零硬编码逆向寻址全书.md       # Gen-1 vs Gen-2 判别、容器结构与零硬编码特征算法
        │   ├── 02_RISC-V补丁工程与五段曲线降压超频实战手册.md      # RV32IMC 编码公式、5 段曲线 Hook、超频与 0x245F ABI
        │   ├── 03_真机刷写验签_全核压测验收与pstore单比特排障圣经.md # pwnage 验签、A/B 槽回读、共轨地板与翻 bit 尸检
        │   └── 04_MTK降压超频33大历史死胡同与反模式警示录.md       # 33 个真实深坑与永久避雷指南
        ├── scripts/
        │   ├── MTK通用硬件闭环降压自动定位与打包工具.py            # 零硬编码侦察、5 段曲线/去高温/KO 接口/GPU 打包工具
        │   ├── MTK固件补丁反汇编与签名核验工具.py                  # 纯 Python 差异审计 + RV32IM 反汇编 + .bss 越界拦截
        │   └── MTK通用手机端CPU全簇逐频压测与VF曲线采集.sh         # 全机型自动寻 policy 与设备树供电轨压测脚本
        └── resources/
            ├── 单文件超长Prompt_直接复制喂给AI即可学会MTK降压.md    # 独立单文件版，可直接粘贴到任意 LLM 使用
            └── 内核在线调压驱动模板/
                ├── mtk_hwloop_uv_ctrl.c                       # 适配 GKI 6.1/6.6/6.12/6.18 的在线调压驱动参考源码
                ├── Makefile
                └── 通用内核接入提示词模板.md
```

---

## 快速使用方式

### 方式一：安装为 AI Agent Skill（推荐）
将本仓库中的 `skills/mtk-universal-oc-uv/` 目录复制到你的 Agent 技能目录（或直接下载解压根目录的 [`MTK全平台通用降压超频技能包_mtk-universal-oc-uv.zip`](./MTK全平台通用降压超频技能包_mtk-universal-oc-uv.zip)）：
- **Antigravity / 通用工作区**：`<你的项目>/.agents/skills/mtk-universal-oc-uv/`
- **Claude Code**：`~/.claude/skills/mtk-universal-oc-uv/`
- **Codex**：`~/.codex/skills/mtk-universal-oc-uv/`

安装后，直接把从手机提取的 `mcupm` / `gpueb` 备份交给 AI，即可按标准七步法自动完成侦察、调参、反汇编核验、重签与压测排障。

### 方式二：单文件超长 Prompt（无需 Skill 环境）
打开 [`单文件超长Prompt_直接复制喂给AI即可学会MTK降压.md`](./skills/mtk-universal-oc-uv/resources/单文件超长Prompt_直接复制喂给AI即可学会MTK降压.md)，全文复制粘贴至任意大模型对话首轮，即可赋予 AI 完整的 MTK 固件降压逆向与排障能力。

---

## 工具链命令行速查

### 1. 零硬编码自动侦察（只读无损，区分架构并自动拆簇）
```bash
python skills/mtk-universal-oc-uv/scripts/MTK通用硬件闭环降压自动定位与打包工具.py mcupm_stock.bin --inspect
python skills/mtk-universal-oc-uv/scripts/MTK通用硬件闭环降压自动定位与打包工具.py gpueb_stock.bin --inspect
```

### 2. 生成 CPU 分簇 × 5 段曲线降压 + 去除高温加压镜像（自动调用 `pwnage24mtk` 重签验签）
```bash
python skills/mtk-universal-oc-uv/scripts/MTK通用硬件闭环降压自动定位与打包工具.py mcupm_stock.bin \
  -o CPU_T3_均衡甜点曲线降压.img \
  --pwnage-dir /path/to/pwnage24mtk-main \
  --curve "P0=25,25,25,26,27" \
  --curve "P4=27,27,26,27,28" \
  --curve "P7=26,26,27,28,29" \
  --set "CCI=27" \
  --remove-hot-boost
```
> - `--curve` 顺序固定为 **`seg 0`（顶频）→ `seg 4`（低频）**，基数 `/32`（`32 = 100%` 原厂裕量）。
> - `--remove-hot-boost` 仅将 `85/95/105°C` 高温强制加压阈值拉升至 `190/195/200°C`，**100% 保留 `<25°C` 低温冷启保护与原厂温度墙**。
> - 旧版 `libsec` 机型可追加 `--legacy`。

### 3. 生成免重启在线实时调压固件（`0x245F` IPI 接口）
```bash
python skills/mtk-universal-oc-uv/scripts/MTK通用硬件闭环降压自动定位与打包工具.py mcupm_stock.bin \
  -o CPU_在线调压接口版.img \
  --pwnage-dir /path/to/pwnage24mtk-main \
  --all 32 \
  --enable-ko-iface \
  --remove-hot-boost \
  --json-meta mcupm_live_meta.json
```

### 4. 生成 GPU 硬件闭环 `baseFC` 降压镜像
```bash
python skills/mtk-universal-oc-uv/scripts/MTK通用硬件闭环降压自动定位与打包工具.py gpueb_stock.bin \
  -o GPU_HWLOOP_50pct.img \
  --pwnage-dir /path/to/pwnage24mtk-main \
  --gpu-scale 50%
```

### 5. 刷前离线安全门禁（反汇编核验 + `.bss` 越界拦截 + 签名检查）
```bash
python skills/mtk-universal-oc-uv/scripts/MTK固件补丁反汇编与签名核验工具.py \
  --orig mcupm_stock.bin \
  --patched CPU_T3_均衡甜点曲线降压.img \
  --pwnage-dir /path/to/pwnage24mtk-main
```

### 6. 手机端通用全簇逐频满载压测（自动枚举 `policy*` 与设备树供电轨）
```sh
su -c 'DURATION=2.0 FREEZE_THERMAL=1 sh /data/local/tmp/MTK通用手机端CPU全簇逐频压测与VF曲线采集.sh'
```

---

## 安全声明与救砖 SOP

1. **刷前必备份**：务必先从手机当前活动槽位（`getprop ro.boot.slot_suffix`）完整导出原厂 `mcupm` / `gpueb` 备份并妥善保存。
2. **刷前必过门禁**：确认最终镜像字节数与原分区逐字节一致、`verify_mtk_image.py --all` 全部子段输出 `Result: VALID`、反汇编无越界写 `.bss` 校准区。
3. **刷后必回读**：通过 `dd ... conv=fsync` 刷写后，强制回读分区 SHA-256 与本地文件 100% 一致后再重启。
4. **10 秒救砖**：若激进档位导致卡第一屏或循环重启，长按 **「电源键 + 音量下」** 进入 Fastboot，刷回原厂备份即可秒恢复：
   ```bash
   fastboot flash mcupm_a mcupm_stock.bin
   fastboot reboot
   ```
   开机后立即保存 `/sys/fs/pstore/console-ramoops-0`，按 [排障圣经](./skills/mtk-universal-oc-uv/references/03_真机刷写验签_全核压测验收与pstore单比特排障圣经.md) 定位单比特翻转或 `CCI` 欠压并回调 `+1/32 ~ +2/32`。
