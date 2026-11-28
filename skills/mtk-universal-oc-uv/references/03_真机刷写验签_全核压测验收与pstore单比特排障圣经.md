# 03 — 真机刷写验签、全核压测验收与 `pstore` 单比特排障圣经

本手册规定了从“补丁构建完成”到“定型稳定毕业镜像”之间每一道实机验证、防砖刷写、共轨排雷与崩溃取证的工业级标准。**遵守本手册，可以把盲刷变砖风险压到零，把每一次欠压崩溃变成精确到单个核心、单个频段的调参路标。**

---

## 一、`pwnage24mtk` 双段重签、截断对齐与验签门禁

MTK 安全启动链（BL2_EXT / LK `libsec`）在加载 `mcupm` 与 `gpueb` 时会逐级校验证书链与主体哈希：
```text
[SEC] tinysys-mcupm-RV33_A cert chain vfy pass
[SEC] image tinysys-mcupm-RV33_A header auth pass
[SEC] image tinysys-mcupm-RV33_A auth pass
```

### 1.1 标准重签铁律
1. **绝不跨厂借用 CERT1/CERT2**：即便同一颗 SoC（例如两款不同品牌的天玑 9300+ 机型）内部 OPP 表逐字节一致，厂商熔丝锁定的 RSA 根公钥也不同！**必须始终在目标设备原厂导出的完整分区底包上就地修改并重签**。
2. **重签与严格分区对齐流程**：
   ```bash
   # 现代 libsec 机型（如天玑 8300/9300/9400）：
   python sign_mtk_cert.py -w patched_raw.bin -o final_signed.img

   # 老款 libsec 机型（若启动报 cert chain fail 则加 --legacy）：
   python sign_mtk_cert.py -w --legacy patched_raw.bin -o final_signed.img
   ```
3. **溢出全零检查与精确长度校准**：
   - `sign_mtk_cert.py` 输出有时会比原厂分区多出少量对齐填充字节或略短于整分区大小（如 `2,097,152 B = 2 MiB`）。
   - **规则**：若输出超出原分区大小，先校验超出部分**全部为 `0x00`** 后截回精确原分区大小（若有非零字节则必须报错中止！）；若不足则末尾补 `0x00` 至精确原分区大小。
4. **双段验签硬指标**：
   ```bash
   python verify_mtk_image.py --all final_signed.img
   ```
   - 必须看到所有子镜像（如 `tinysys-mcupm-RV33_A` 与 `mcupm-xfile`）全部返回 **`Result: VALID`**，且 **`INVALID` 计数严格等于 `0`**！

---

## 二、A/B 双槽安全刷写与 10 秒 Fastboot 救砖 SOP

### 2.1 刷写前 4 项强制核验
1. 已获得设备持有者对本次刷写目标路径与参数的**明确授权**；
2. 确认当前活跃槽位：`adb shell getprop ro.boot.slot_suffix`（输出 `_a` 则刷 `mcupm_a`，输出 `_b` 则刷 `mcupm_b`；**无槽位单分区老机型为 `mcupm`**）；
3. 已把原厂未改备份（`mcupm_stock_backup.bin`）和上一版已验证稳开机的“保底稳版”放在电脑触手可及的位置；
4. 记录待刷文件的本地完整 SHA-256。

### 2.2 刷写与重启前强制回读（杜绝半写/缓存未落盘）
> 在 KernelSU 环境下，单条 `su -c` 遇到复杂引号易出错，推荐交互式 `su` 管道或脚本文件执行：
```sh
SLOT=$(getprop ro.boot.slot_suffix)
IMG=/data/local/tmp/mcupm_cand.img
DEV=/dev/block/by-name/mcupm${SLOT}
SZ=$(wc -c < "$IMG")

echo "=== 1. 待刷文件 SHA256 ==="
sha256sum "$IMG"

echo "=== 2. 同步写入 $DEV ==="
dd if="$IMG" of="$DEV" bs=4096 conv=fsync
sync

echo "=== 3. 块设备原样回读校验（必须与第1步逐字一致！）==="
head -c "$SZ" "$DEV" | sha256sum
```
**只有当第 3 步块设备回读哈希与第 1 步本地哈希 100% 一致时，才允许执行 `adb reboot`！**

### 2.3 救砖 SOP（适用于任何降压过头导致的不开机/卡第一屏/循环重启）
`mcupm` 与 `gpueb` 均位于 Bootloader 之后的运行时加载链路，**即使刷入极端清零档导致开不了机，也绝不会损坏 BootROM / Preloader / Fastboot**：
1. 强制长按 **「电源键 + 音量下键」** 约 10~15 秒，直到震动进入 Fastboot 界面（极少数严重看门狗重启时可在黑屏瞬间按住音量下并插 USB 线进 Fastboot）；
2. 执行单条命令秒还原：
   ```bash
   fastboot flash mcupm_a mcupm_stock_backup.bin
   fastboot reboot
   ```
3. 开机后立刻抓取 `/sys/fs/pstore/` 崩溃日志（**千万不要先再重启一次，否则 ramoops 会被覆盖！**）。

---

## 三、真实硬件观测口径：如何 100% 区分“真降压”与“账面假降压”

### 3.1 动态按名/按设备树寻找真实 PMIC 供电轨
**严禁写死 `/sys/class/regulator/regulator.15`**——同款手机换一个内核版本（例如原厂 6.1 换自编译 6.18），regulator 探测顺序变化会导致编号漂移（例如 `mt6373_vbuck9` 从 `regulator.65` 漂移到 `regulator.73`）！

正确定位方法（优先级由高到低）：
1. **设备树 `proc-supply` 物理溯源**（100% 跨平台通用）：
   读取 `/sys/devices/system/cpu/cpu<N>/of_node/proc-supply` 的 4 字节 phandle，与 `/sys/class/regulator/regulator.*/of_node/phandle` 比对，精确找出每个 `policy` 的物理 Buck 节点！
2. **按 regulator `name` 匹配**：
   遍历 `/sys/class/regulator/regulator.*/name`，结合已知 MTK PMIC 命名规律核验：
   - **MT6316**（常见外挂多相 Buck，命名如 `8_vbuck3`、`6_vbuck1`、`7_vbuck1`）：9-bit 双字节原子编码，精细步进 **`2.50 mV/step`** 或 `5.00 mV/step`；
   - **MT6373 / MT6363**（常见主/副 PMIC，命名如 `mt6373_vbuck9`、`mt6373_vbuck3`）：8-bit 单字节编码，步进 **`6.25 mV/step`**。
   - **验证方法**：只把目标簇从最低频拉到最高频并绑核满载，其余簇钉死最低频——**唯一跟着同步剧烈拉升的那个 `regulator.*/microvolts` 就是该簇的真供电轨！**

### 3.2 重大排雷：超大核 + CCI/L3 共轨水平地板现象
在诸多天玑平台上，**超大核（如 `policy7`）与共享缓存/总线（`CCI / DSU`）物理共享同一颗 Buck（如 `mt6373_vbuck9`）**，硬件 HBVC 实时输出：
$$V_{\text{rail}} = \max(V_{\text{CPU7}}, V_{\text{CCI}})$$
- **典型陷阱症状**：在某套第三方/魔改内核下，超大核在 `600 ~ 3000 MHz` 无论怎么降压，电压读数全程拉成一条 `862.50 mV` 的水平直线，直到 `3100 ~ 3400 MHz` 才开始爬坡。
- **真实根因**：该内核缺少或未激活 `mtk-cci-devfreq` / `dvfsrc` 降频投票，导致 CCI 长期顶死在最高频（如 `1950 MHz`，需求约 `862.5 mV`），把整条共轨托成高地板！换回正常调频的原厂内核后，低频瞬间回落至 `543.75 mV`！
- **测试规范**：测超大核时必须把小核和中核钉死最低频以降低 CCI 频率需求；若内核本身锁死了 CCI，则重点验收高于地板的顶频爬坡段（`3100 ~ 3400 MHz`）并标注内核 CCI 问题。

### 3.3 定核真频核验：粉碎 `scaling_cur_freq` 幻觉与 `taskset` 掩码坑
1. **为什么不能只看 `scaling_cur_freq` / `cpuinfo_cur_freq` / 第三方浮窗？**
   - 它们大多只汇报 Linux 写入 CSRAM 的**请求频率**！如果硬件 FLL 因为电压不足或撞到 `vupper` 而自动塌频（Clock Stretching / Droop Throttle），`scaling_cur_freq` 依然厚颜无耻地显示 `3400000`，只有 **PMU `cpu-cycles` 硬件计数器**和**固定迭代次数的真实算力吞吐（批/秒）**会诚实暴露频率塌陷！
2. **Android `toybox taskset` 致命语法坑**：
   - GNU/新版 `taskset -c 7` 表示绑定 CPU7；
   - 旧版 Android `toybox taskset <mask>` **不识别 `-c` 且第一个参数是 16 进制位掩码**！如果你误写 `taskset 7` 想绑 CPU7，实际二进制是 `0b0111`，负载全跑到了 **CPU0/1/2 小核**上；CPU7 对应的 16 进制掩码是 `0x80`（`1 << 7`）！
   - 本技能附带的 [MTK通用手机端CPU全簇逐频压测与VF曲线采集.sh](../scripts/MTK通用手机端CPU全簇逐频压测与VF曲线采集.sh) 已内置自动探测 `taskset -c` vs `1 << cpu` 16 进制掩码，并同时采集 `simpleperf` 实频与全核算力线性度。
3. **GPU 双域专属防伪口径**：
   - 必须通过 `gpufreq_status` 确认 **`PowerCount:1 Active:1 BUCK:1`**（真实 3D/OpenCL/Vulkan 渲染满载态），绝不把断电休眠的 `450 mV` park 值当降压成绩；
   - **GPU TOP**：看硬件频率计 `FmeterFreq`（如 `FQMTR=0x9002`）+ `ReguVolt`；
   - **GPU STACK**：严禁看停在 `260 MHz` 的休眠 PLL（`0x9000`），必须核对 **`PTP3 OutFreq` + 渲染帧率/算力 + `ReguVolt`**！

---

## 四、二分夹逼摸底法与硬件崩溃（`pstore` / `expdb`）精确尸检指南

### 4.1 科学单变量二分夹逼工作流
1. **单簇隔离**：摸某一个簇（如超大核 `P7` 或小核 `P0`）的物理底线时，**保持其余所有簇与 CCI 锁在已验证稳过的保守档位**！绝不同时大改 4 个簇然后猜是谁崩的。
2. **二分下探**：例如已知 `k = 28` 稳过、`k = 20` 崩，下一版直接测中点 `k = 24`；稳则测 `22`，崩则测 `26` —— 最多 3 次测试就能把单簇精度锁死到 `±1/32`（约 `±3~5 mV`）。
3. **安全毕业余量**：找到崩溃临界点 `k_fail` 后，**向安全方向至少回调 `+2/32`（稳健日用 `+3/32`）**，留足硅片老化、冬夏温差与极端 SIMD/AVX 混合指令负载余量。

### 4.2 崩溃日志四级尸检对照表

重启进系统后，立即执行只读采集：
```sh
ls -la /sys/fs/pstore/
cat /sys/fs/pstore/console-ramoops-0 | tail -n 120
cat /data/vendor/aee_exp/crash_history.txt 2>/dev/null | tail -n 30
```

| 崩溃现象与日志指纹 | 100% 物理根因判定 | 精确修复动作 |
| :--- | :--- | :--- |
| **`expdb` BL2_EXT 报 `[SEC] ... auth fail`** | 重签格式不符（缺 `--legacy`）、分区大小错位或跨厂底包 | 检查原厂备份、核对 `verify_mtk_image.py --all` 双段 `VALID`、核对精确分区大小 |
| **BL31 串口出现大面积 ASCII 字符单比特乱码**（如 `NOTICE` 变成 `NJPICE2` / `LOTICE`）+ `PMIF` 写极低压（如 `482mV`）+ `LASTPC CPU0` 死锁 | 全簇或小核电压被拉穿 SRAM/逻辑保持底线（典型如 `k=0` 或极低 `k`） | 大幅回调对应簇（尤其 `P0` 小核）至安全区间（`>= 22/32`） |
| **内核日志已出现 `MCUPM: Alive`，但启动 ~10s 或压测时在 `CPU: N` 崩溃，且 `X_reg ^ PC` 为单比特/极少比特差**（例如 `0xffffffdfdf5faef4 ^ 0xffffffdfdfdfaef4 = 0x00800000`，仅 bit 23 翻转） | **教科书级纯硅片欠压翻 bit！** `mcupm` 补丁代码本身完全正确，仅 `CPU: N` 所在簇当前运行频段电压触及物理下限 | 将 `CPU: N` 对应簇在崩溃频点所属的 `seg` 回调 **`+1/32` ~ `+2/32`** |
| **`dmesg-ramoops` 显示中核（如 `CPU5`）在普通寄存器指令取指爆 `synchronous external abort: 0x86000010` + `Tainted: [M]=MACHINE_CHECK`，且 0.3ms 内超大核野指针并 `SMP: failed to stop secondary CPUs`** | **共享 `CCI / DSU`（L3 缓存总线）欠压失稳！** L3 读指令返回硬件总线错直接牵连多簇核同步崩溃 | 立刻将 **`CCI / DSU`** 的 `k` 抬回 **`27/32 ~ 28/32`（`84.4% ~ 87.5%`）** |
| **开机能进系统，但全核三轨电压被钉死在某个异常固定值、系统剧烈卡顿、`command3` 超时** | **Code Cave 踩踏了 `.bss` 校准缓存（如 `0x57CDC`）或指令覆盖越界！** | 立刻核查 `MTK固件补丁反汇编与签名核验工具.py` 的 diff 报告，确保 Code Cave 位于 `.text` 尾部零填充区 |
| **压测高频档时算力骤降（如掉到 `600 MHz` 水平）或无故被锁频** | 误删了 `mcupm` 原生温度墙（`hbvc_set_thermal_cap`），或压测未冷机触发系统温控 | 恢复原厂 `mcupm` 温度墙（**只删 EEM 高温强制加压，不删温度墙**），并在冷机 `<55°C` 重测 |
