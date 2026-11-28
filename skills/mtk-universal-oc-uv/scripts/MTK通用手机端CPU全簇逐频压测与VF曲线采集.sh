#!/system/bin/sh
# MTK 全机型通用手机端 CPU 全簇逐频满载压测与 V-F 曲线采集脚本
# 通用特性：
#   1. 零硬编码机型拓扑：自动枚举 /sys/devices/system/cpu/cpufreq/policy* 及各簇核心列表；
#   2. 零硬编码供电轨：优先通过设备树 cpu*/of_node/proc-supply phandle 自动匹配各簇真实 PMIC regulator，
#      并支持通过环境变量 RAIL_MAP="0:8_vbuck3 4:6_vbuck1 7:mt6373_vbuck9" 手动指定或覆盖；
#   3. 兼容 1~16 核与 GNU/toybox 两种 taskset 语法（彻底规避 toybox 16 进制位掩码错绑坑）；
#   4. 每档同步采集：目标频率、请求频率、PMU 硬件实频(simpleperf)、PMIC 真实电压(中位/最小/最大)、
#      全核算力吞吐(批/秒)、芯片最高温度及压测前后 /sys/fs/pstore 变化；
#   5. 零删除命令，trap 自动无损恢复所有簇调速器、频限与冻结的温控服务。
#
# 常用环境变量：
#   DURATION=2.0          每档满载秒数（默认 2.0）
#   SETTLE=0.25           切频稳压等待秒数（默认 0.25）
#   SAMPLES=9             每档 PMIC 采样次数（默认 9）
#   STEP=1                频点抽样步长（1=全档，2=隔档快测）
#   CLUSTERS=""           限定测试的 policy 编号（默认留空=自动全测，如 CLUSTERS="0 4 7"）
#   RAIL_MAP=""           可选手动指定供电轨映射（如 RAIL_MAP="0:8_vbuck3 4:6_vbuck1 7:mt6373_vbuck9"）
#   FREEZE_THERMAL=0      设为 1 时压测期间临时挂起系统温控服务，退出自动恢复
#   OUT_FILE=""           自定义报告输出路径

set -u

DURATION="${DURATION:-2.0}"
SETTLE="${SETTLE:-0.25}"
SAMPLES="${SAMPLES:-9}"
STEP="${STEP:-1}"
CLUSTERS="${CLUSTERS:-}"
RAIL_MAP="${RAIL_MAP:-}"
FREEZE_THERMAL="${FREEZE_THERMAL:-0}"

if [ "$(id -u 2>/dev/null)" != "0" ]; then
  echo "错误：本脚本需要 root 权限（例如 su -c sh $0）" >&2
  exit 1
fi

TS="$(date +%Y%m%d_%H%M%S 2>/dev/null || echo 00000000_000000)"
if [ -n "${OUT_FILE:-}" ]; then
  REPORT="$OUT_FILE"
elif [ -d /sdcard ]; then
  REPORT="/sdcard/MTK通用CPU全簇压测报告_${TS}.txt"
else
  REPORT="/data/local/tmp/MTK通用CPU全簇压测报告_${TS}.txt"
fi

WORK_DIR="/data/local/tmp/mtk_uv_stress_${TS}"
mkdir -p "$WORK_DIR" 2>/dev/null || { echo "错误：无法创建工作目录 $WORK_DIR" >&2; exit 1; }

# 1. 自动发现所有 cpufreq policy（按编号升序）
ALL_POLICIES=""
for p in /sys/devices/system/cpu/cpufreq/policy*; do
  [ -d "$p" ] || continue
  id="${p##*policy}"
  ALL_POLICIES="$ALL_POLICIES $id"
done
ALL_POLICIES="$(printf '%s\n' $ALL_POLICIES | awk 'NF>0' | sort -n | tr '\n' ' ')"
[ -n "$ALL_POLICIES" ] || { echo "错误：未发现任何 cpufreq policy 目录" >&2; exit 1; }

TARGET_POLICIES="$ALL_POLICIES"
[ -n "$CLUSTERS" ] && TARGET_POLICIES="$CLUSTERS"

# 2. 按名称或设备树 proc-supply phandle 动态解析 PMIC regulator 节点
find_reg_by_name() {
  for r in /sys/class/regulator/regulator.*; do
    [ -r "$r/name" ] && [ -r "$r/microvolts" ] || continue
    if [ "$(cat "$r/name" 2>/dev/null)" = "$1" ]; then
      echo "$r/microvolts"
      return 0
    fi
  done
  return 1
}

read_u32_be_hex() {
  [ -r "$1" ] || return 1
  od -An -tx1 -N4 "$1" 2>/dev/null | tr -d ' \n'
}

resolve_policy_rail() {
  pol="$1"
  # 优先查 RAIL_MAP 显式映射
  for kv in $RAIL_MAP; do
    k="${kv%%:*}"
    v="${kv#*:}"
    if [ "$k" = "$pol" ]; then
      if [ -r "$v" ]; then
        echo "$v"
        return 0
      fi
      find_reg_by_name "$v" && return 0
    fi
  done

  # 其次通过设备树 cpu<pol>/of_node/proc-supply phandle 精确溯源
  ph_file="/sys/devices/system/cpu/cpu${pol}/of_node/proc-supply"
  if [ -r "$ph_file" ]; then
    target_ph="$(read_u32_be_hex "$ph_file")"
    if [ -n "$target_ph" ]; then
      for r in /sys/class/regulator/regulator.*; do
        [ -r "$r/of_node/phandle" ] && [ -r "$r/microvolts" ] || continue
        rph="$(read_u32_be_hex "$r/of_node/phandle")"
        if [ "$rph" = "$target_ph" ]; then
          echo "$r/microvolts"
          return 0
        fi
      done
    fi
  fi

  # 再次尝试读取 cpufreq/MTK 常见命名启发式回退
  for cand in "vproc${pol}" "proc${pol}"; do
    find_reg_by_name "$cand" && return 0
  done
  echo "NONE"
  return 1
}

# 3. 备份全部 policy 原始状态（写入工作目录状态文件，便于 trap 恢复）
STATE_FILE="$WORK_DIR/orig_state.txt"
: > "$STATE_FILE"
for pol in $ALL_POLICIES; do
  pdir="/sys/devices/system/cpu/cpufreq/policy${pol}"
  omin="$(cat "$pdir/scaling_min_freq" 2>/dev/null || echo 0)"
  omax="$(cat "$pdir/scaling_max_freq" 2>/dev/null || echo 0)"
  ogov="$(cat "$pdir/scaling_governor" 2>/dev/null || echo schedutil)"
  lmin="$(tr ' ' '\n' < "$pdir/scaling_available_frequencies" 2>/dev/null | awk 'NF>0' | sort -n | head -n 1)"
  echo "$pol $omin $omax $ogov $lmin" >> "$STATE_FILE"
done

# 4. 绑核模式自动检测（支持 up to 16 核）
TASKSET_MODE="none"
if command -v taskset >/dev/null 2>&1; then
  if taskset -c 0 true >/dev/null 2>&1; then
    TASKSET_MODE="dash_c"
  elif taskset 1 true >/dev/null 2>&1; then
    TASKSET_MODE="hex_mask"
  fi
fi

cpu_to_hexmask() {
  awk -v c="$1" 'BEGIN { printf "%x", lshift(1, c) }' 2>/dev/null || \
    awk -v c="$1" 'BEGIN { v=1; for (i=0; i<c; i++) v*=2; printf "%x", v }'
}

run_pinned_bg() {
  cpu="$1"
  shift
  case "$TASKSET_MODE" in
    dash_c)   taskset -c "$cpu" "$@" & ;;
    hex_mask) taskset "$(cpu_to_hexmask "$cpu")" "$@" & ;;
    *)        "$@" & ;;
  esac
}

HAS_SIMPLEPERF=0
if command -v simpleperf >/dev/null 2>&1; then
  if simpleperf stat -e cpu-cycles --cpu 0 --duration 0.05 >/dev/null 2>&1; then
    HAS_SIMPLEPERF=1
  fi
fi

ACTIVE_PIDS=""
FROZEN_PIDS=""

set_range() {
  d="$1"; mn="$2"; mx="$3"
  cur_mx="$(cat "$d/scaling_max_freq" 2>/dev/null)"
  if [ -n "$cur_mx" ] && [ "$mn" -gt "$cur_mx" ] 2>/dev/null; then
    echo "$mx" > "$d/scaling_max_freq" 2>/dev/null
    echo "$mn" > "$d/scaling_min_freq" 2>/dev/null
  else
    echo "$mn" > "$d/scaling_min_freq" 2>/dev/null
    echo "$mx" > "$d/scaling_max_freq" 2>/dev/null
  fi
}

lock_freq() {
  echo "performance" > "$1/scaling_governor" 2>/dev/null || true
  set_range "$1" "$2" "$2"
}

stop_active_loads() {
  for p in $ACTIVE_PIDS; do kill "$p" 2>/dev/null || true; done
  wait 2>/dev/null || true
  ACTIVE_PIDS=""
}

cleanup() {
  stop_active_loads
  for p in $FROZEN_PIDS; do kill -CONT "$p" 2>/dev/null || true; done
  while read -r pol omin omax ogov _lmin; do
    pdir="/sys/devices/system/cpu/cpufreq/policy${pol}"
    set_range "$pdir" "$omin" "$omax"
    echo "$ogov" > "$pdir/scaling_governor" 2>/dev/null || true
  done < "$STATE_FILE"
}
trap cleanup EXIT INT TERM

if [ "$FREEZE_THERMAL" = "1" ]; then
  for svc in mi_thermald thermald thermal_core thermal-engine android.hardware.thermal-service.mediatek; do
    for p in $(pidof "$svc" 2>/dev/null || true); do
      kill -STOP "$p" 2>/dev/null && FROZEN_PIDS="$FROZEN_PIDS $p"
    done
  done
fi

read_max_cpu_temp() {
  best=0
  for tz in /sys/class/thermal/thermal_zone*; do
    [ -r "$tz/type" ] && [ -r "$tz/temp" ] || continue
    tp="$(cat "$tz/type" 2>/dev/null)"
    case "$tp" in
      *cpu*|*CPU*|*soc_max*|*big*|*little*|*mid*|*ts_cpu*|*mtktscpu*)
        val="$(cat "$tz/temp" 2>/dev/null)"
        case "$val" in ''|*[!0-9-]*) continue ;; esac
        [ "$val" -gt "$best" ] && best="$val"
        ;;
    esac
  done
  if [ "$best" -gt 1000 ]; then
    awk -v t="$best" 'BEGIN { printf "%.1f", t/1000.0 }'
  elif [ "$best" -gt 0 ]; then
    printf "%s.0" "$best"
  else
    printf "NA"
  fi
}

get_opps() {
  tr ' ' '\n' < "$1/scaling_available_frequencies" \
    | awk 'NF>0 {a[$1]=1} END {for (k in a) print k}' \
    | sort -n \
    | awk -v s="$STEP" 'NR==1 || (NR-1)%s==0 {print; last=$0} END {if ($0!=last && NF>0) print}'
}

stat_mv_triple() {
  printf '%s\n' $1 | sort -n | awk '
    NF>0 { a[++n]=$1 }
    END {
      if (n==0) { printf "NA|NA|NA"; exit }
      printf "%.2f|%.1f|%.1f", a[int((n+1)/2)]/1000.0, a[1]/1000.0, a[n]/1000.0
    }'
}

measure_pmu_mhz() {
  [ "$HAS_SIMPLEPERF" = "1" ] || { echo "NA"; return; }
  simpleperf stat -e cpu-cycles --cpu "$1" --duration "$2" 2>&1 | awk '
    /cpu-cycles/ { gsub(/,/, "", $1); cyc = $1 + 0 }
    /Total test time:/ { t = $4 + 0 }
    END { if (cyc > 0 && t > 0) printf "%.1f", (cyc / t) / 1000000.0; else printf "NA" }'
}

SLOT="$(getprop ro.boot.slot_suffix 2>/dev/null || echo '')"
MCUPM_DEV="/dev/block/by-name/mcupm${SLOT}"
MCUPM_SHA="$(sha256sum "$MCUPM_DEV" 2>/dev/null | cut -c1-16 || echo unknown)"
PSTORE_BEFORE="$(ls /sys/fs/pstore 2>/dev/null | wc -l | tr -d ' ')"
T_ALL_START="$(cut -d' ' -f1 /proc/uptime)"

{
  echo "================================================================================"
  echo "             MTK 全机型通用 CPU 全簇逐频满载压测汇总报告"
  echo "================================================================================"
  echo "测试时间      : $(date '+%Y-%m-%d %H:%M:%S' 2>/dev/null || echo "$TS")"
  echo "设备 / 硬件   : $(getprop ro.product.model 2>/dev/null) / $(getprop ro.hardware 2>/dev/null) ($(getprop ro.product.device 2>/dev/null))"
  echo "内核版本      : $(uname -r 2>/dev/null)"
  echo "活动槽 mcupm  : $MCUPM_DEV (SHA256=$MCUPM_SHA)"
  echo "绑核 / PMU    : taskset=$TASKSET_MODE | simpleperf=$HAS_SIMPLEPERF"
  echo "压测参数      : 每档 ${DURATION}s | 稳压 ${SETTLE}s | 采样 ${SAMPLES} 次 | STEP=${STEP} | 冻温控=${FREEZE_THERMAL}"
  echo "发现的簇与供电轨:"
  for pol in $ALL_POLICIES; do
    pdir="/sys/devices/system/cpu/cpufreq/policy${pol}"
    rcpus="$(cat "$pdir/related_cpus" 2>/dev/null || echo "$pol")"
    vnode="$(resolve_policy_rail "$pol" || echo NONE)"
    rname="未自动匹配(可用 RAIL_MAP 指定)"
    [ "$vnode" != "NONE" ] && rname="$(cat "${vnode%/microvolts}/name" 2>/dev/null || echo custom)"
    echo "  - policy${pol} (CPUs: $rcpus) -> $vnode ($rname)"
  done
  echo "压测前 pstore : ${PSTORE_BEFORE} 个文件"
  echo "================================================================================"
  echo ""
} > "$REPORT"

echo "开始 MTK 通用全簇逐频满载压测，中文报告将保存至: $REPORT"
SUMMARY_TMP="$WORK_DIR/summary.txt"
step_seq=0

for pol in $TARGET_POLICIES; do
  pdir="/sys/devices/system/cpu/cpufreq/policy${pol}"
  [ -d "$pdir" ] || continue
  cpus="$(cat "$pdir/related_cpus" 2>/dev/null || echo "$pol")"
  pmu_cpu="$(printf '%s\n' $cpus | head -n 1)"
  vnode="$(resolve_policy_rail "$pol" || echo NONE)"
  cshort="P${pol}"

  # 非当前测试簇压至最低频，降低共轨与热串扰
  while read -r opol _omin _omax _ogov olmin; do
    [ "$opol" = "$pol" ] && continue
    [ -n "$olmin" ] && set_range "/sys/devices/system/cpu/cpufreq/policy${opol}" "$olmin" "$olmin"
  done < "$STATE_FILE"

  flist="$(get_opps "$pdir")"
  ftotal="$(printf '%s\n' "$flist" | wc -l | tr -d ' ')"

  echo ""
  echo ">>> 正在压测 policy${pol} (CPUs: ${cpus} | 供电轨: ${vnode} | 共 ${ftotal} 档)"
  {
    echo "--------------------------------------------------------------------------------"
    echo "【policy${pol} | CPUs: ${cpus} | 供电轨: ${vnode}】共 ${ftotal} 档"
    echo "--------------------------------------------------------------------------------"
    printf "%-4s | %-9s | %-9s | %-9s | %-20s | %-10s | %-6s | %-8s\n" \
      "序号" "目标(MHz)" "请求(MHz)" "PMU(MHz)" "电压中位(最小-最大)mV" "全核算力/s" "温度°C" "状态"
    echo "-----+-----------+-----------+-----------+----------------------+------------+--------+----------"
  } >> "$REPORT"

  idx=0; min_v="999999"; max_v="0"; max_f_mhz="0"; max_pmu="NA"; max_tput="0"
  top_v_med="NA"; top_temp="NA"; abnormal_cnt=0; max_temp="0"

  for fkhz in $flist; do
    idx=$((idx + 1))
    step_seq=$((step_seq + 1))
    target_mhz="$(awk -v f="$fkhz" 'BEGIN { printf "%.0f", f/1000.0 }')"

    lock_freq "$pdir" "$fkhz"
    sleep "$SETTLE"

    t_start="$(cut -d' ' -f1 /proc/uptime)"
    t_stop="$(awk -v a="$t_start" -v d="$DURATION" 'BEGIN { printf "%.3f", a + d }')"

    ACTIVE_PIDS=""
    for c in $cpus; do
      wout="$WORK_DIR/w_${step_seq}_cpu${c}.txt"
      run_pinned_bg "$c" awk -v tend="$t_stop" '
        BEGIN {
          acc = 1; batches = 0
          while (1) {
            for (i = 0; i < 30000; i++) acc = (acc * 1103515245 + 12345) % 2147483647
            batches++
            getline up < "/proc/uptime"; close("/proc/uptime")
            split(up, u, " ")
            if ((u[1] + 0) >= tend) break
          }
          printf "%d\n", batches
        }' > "$wout" 2>/dev/null
      ACTIVE_PIDS="$ACTIVE_PIDS $!"
    done

    sleep 0.15
    pmu_file="$WORK_DIR/pmu_${step_seq}.txt"
    pmu_dur="$(awk -v d="$DURATION" 'BEGIN { x=d*0.55; if(x<0.4)x=0.4; if(x>1.5)x=1.5; printf "%.2f", x }')"
    if [ "$HAS_SIMPLEPERF" = "1" ]; then
      measure_pmu_mhz "$pmu_cpu" "$pmu_dur" > "$pmu_file" &
      pmu_pid=$!
    else
      echo "NA" > "$pmu_file"
      pmu_pid=""
    fi

    vsamples=""
    k=0
    while [ "$k" -lt "$SAMPLES" ]; do
      if [ "$vnode" != "NONE" ] && [ -r "$vnode" ]; then
        v="$(cat "$vnode" 2>/dev/null)"
        [ -n "$v" ] && vsamples="$vsamples $v"
      fi
      k=$((k + 1))
      sleep 0.05
    done
    cur_khz="$(cat "$pdir/scaling_cur_freq" 2>/dev/null || echo 0)"
    cur_mhz="$(awk -v f="$cur_khz" 'BEGIN { printf "%.0f", f/1000.0 }')"
    temp_c="$(read_max_cpu_temp)"

    for p in $ACTIVE_PIDS; do wait "$p" 2>/dev/null || true; done
    ACTIVE_PIDS=""
    [ -n "$pmu_pid" ] && wait "$pmu_pid" 2>/dev/null || true
    pmu_mhz="$(cat "$pmu_file" 2>/dev/null || echo NA)"

    total_batches=0
    for c in $cpus; do
      b="$(cat "$WORK_DIR/w_${step_seq}_cpu${c}.txt" 2>/dev/null || echo 0)"
      case "$b" in ''|*[!0-9]*) b=0 ;; esac
      total_batches=$((total_batches + b))
    done
    tput_ps="$(awk -v b="$total_batches" -v d="$DURATION" 'BEGIN { printf "%.1f", (d>0)?(b/d):0 }')"

    vtriple="$(stat_mv_triple "$vsamples")"
    vmed="$(echo "$vtriple" | cut -d'|' -f1)"
    vmin="$(echo "$vtriple" | cut -d'|' -f2)"
    vmax="$(echo "$vtriple" | cut -d'|' -f3)"
    if [ "$vmin" = "$vmax" ]; then vdisp="$vmed"; else vdisp="${vmed}(${vmin}-${vmax})"; fi

    status="正常"
    if [ "$cur_khz" -lt $((fkhz - 26000)) ] 2>/dev/null; then
      status="被限频"; abnormal_cnt=$((abnormal_cnt + 1))
    elif [ "$pmu_mhz" != "NA" ]; then
      ok_r="$(awk -v p="$pmu_mhz" -v t="$target_mhz" 'BEGIN { print (t>0 && p<t*0.92)?0:1 }')"
      [ "$ok_r" = "0" ] && { status="PMU偏低"; abnormal_cnt=$((abnormal_cnt + 1)); }
    fi

    if [ "$vmed" != "NA" ]; then
      min_v="$(awk -v a="$min_v" -v b="$vmed" 'BEGIN { print (b<a)?b:a }')"
      max_v="$(awk -v a="$max_v" -v b="$vmed" 'BEGIN { print (b>a)?b:a }')"
    fi
    [ "$temp_c" != "NA" ] && max_temp="$(awk -v a="$max_temp" -v b="$temp_c" 'BEGIN { print (b>a)?b:a }')"
    max_f_mhz="$target_mhz"; max_pmu="$pmu_mhz"; max_tput="$tput_ps"; top_v_med="$vmed"; top_temp="$temp_c"

    line="$(printf "%4d | %9s | %9s | %9s | %-20s | %10s | %6s | %s" \
      "$idx" "$target_mhz" "$cur_mhz" "$pmu_mhz" "$vdisp" "$tput_ps" "$temp_c" "$status")"
    echo "$line" >> "$REPORT"
    echo "  [$cshort $idx/$ftotal] 目标=${target_mhz}MHz 请求=${cur_mhz}MHz PMU=${pmu_mhz}MHz 电压=${vdisp}mV 算力=${tput_ps}/s 温度=${temp_c}°C [$status]"
  done

  printf "%-6s | 档数:%-2s | 最高:%-4sMHz | PMU:%-6sMHz | 顶档电压:%-7smV | 区间:%-6s~%-6smV | 顶档算力:%-7s/s | 峰值温:%-4s°C | 异常:%s\n" \
    "$cshort" "$ftotal" "$max_f_mhz" "$max_pmu" "$top_v_med" "$min_v" "$max_v" "$max_tput" "$max_temp" "$abnormal_cnt" >> "$SUMMARY_TMP"
done

T_ALL_END="$(cut -d' ' -f1 /proc/uptime)"
ELAPSED="$(awk -v a="$T_ALL_START" -v b="$T_ALL_END" 'BEGIN { printf "%.1f", b-a }')"
PSTORE_AFTER="$(ls /sys/fs/pstore 2>/dev/null | wc -l | tr -d ' ')"

{
  echo ""
  echo "================================================================================"
  echo "                             最终中文总览"
  echo "================================================================================"
  cat "$SUMMARY_TMP"
  echo "--------------------------------------------------------------------------------"
  echo "总耗时          : ${ELAPSED} 秒"
  echo "压测前后 pstore : 压测前 ${PSTORE_BEFORE} 个 -> 压测后 ${PSTORE_AFTER} 个"
  if [ "$PSTORE_AFTER" = "$PSTORE_BEFORE" ]; then
    echo "稳定性结论      : 全簇全档压测顺利完成，无新增 pstore 异常。"
  else
    echo "稳定性结论      : 警告！pstore 文件数有新增，请立即检查 /sys/fs/pstore 日志！"
  fi
  echo "================================================================================"
} >> "$REPORT"

echo ""
echo "全部测试完成（耗时 ${ELAPSED}s），已自动恢复原始频限、调速器与温控服务。"
echo "报告路径: $REPORT"
cat "$SUMMARY_TMP"
