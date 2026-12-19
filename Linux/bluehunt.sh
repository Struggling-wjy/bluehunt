#!/usr/bin/env bash
# ==============================================================================
#  BlueHunt - 蓝队主机深度入侵检测工具 (Host Deep Intrusion Detection)
#  版本: v1.0.0
#  说明: 单文件、只读采集、尽量少的依赖；对 Linux 主机进行攻防演习/应急响应
#        深度排查，自动生成 HTML/TXT/JSON 报告及原始证据包。
#  用法: bash bluehunt.sh -h
# ==============================================================================
BH_NAME="蓝队主机深度入侵检测工具"
BH_EN="BlueHunt Host Deep Intrusion Detection Tool"
BH_VER="1.0.0"

if [ -z "${BASH_VERSION:-}" ]; then
  echo "请使用 bash 运行本脚本: bash $0" >&2
  exit 1
fi
if [ "${BASH_VERSINFO[0]:-0}" -lt 4 ]; then
  echo "[!] 本工具需要 bash 4.0 及以上版本" >&2
  exit 1
fi

# ============================== 全局默认参数 ==============================
MODE="standard"
OUTPUT_DIR="$PWD"
LOG_DAYS=7
WATCH_DAYS=7
QUIET=0
USE_COLOR=1
USER_WEBROOTS=()

# ============================== 运行时变量 ==============================
RUN_TS="$(date '+%Y%m%d_%H%M%S' 2>/dev/null || echo 00000000_000000)"
RUN_HUMAN="$(date '+%Y-%m-%d %H:%M:%S' 2>/dev/null)"
HOST_RAW="$(hostname 2>/dev/null || echo unknown)"
HOST_SAFE="$(printf '%s' "$HOST_RAW" | tr -c 'A-Za-z0-9_.-' '_')"
[ -z "$HOST_SAFE" ] && HOST_SAFE="unknown"
REPORT_NO="BH-${RUN_TS}-${HOST_SAFE}"
T_START=0
T_END=0

# 产物路径（init_run 中设置）
RESULT_DIR=""
RAW_DIR=""
WORK_DIR=""
CMD_LOG=""
REPORT_HTML=""
REPORT_TXT=""
REPORT_JSON=""

# 模块元数据
MOD_IDS=(SYS ACC PRO NET PER FILE RTK LOG BAS)
MOD_NAMES=("系统基础信息" "账号与认证安全" "进程与内核" "网络连接与端口" "持久化与自启动" "文件系统与 Webshell" "Rootkit 与后门痕迹" "日志与命令历史" "安全基线配置")
MOD_DESCS=(
  "主机名、发行版、内核、架构、资源与虚拟化环境"
  "账号口令、特权账号、sudo、PAM、SSH 公钥与登录记录"
  "进程快照、可疑命令行、可执行文件/环境变量异常、内核模块"
  "监听端口、外联连接、hosts/DNS、防火墙与 NAT 规则"
  "crontab、at、systemd、init 脚本、Shell 启动文件、udev 规则"
  "近期变更文件、完整性校验、临时目录、SUID、权限、隐藏文件、Webshell"
  "ld.so.preload 劫持、隐藏进程、/dev 异常文件"
  "日志完整性、SSH 认证日志、账号变更、cron 日志、命令历史"
  "SELinux/AppArmor、SSH 服务配置、口令策略、审计服务"
)
MOD_DUR=()
for _m in "${MOD_IDS[@]}"; do MOD_DUR+=(""); done

# 风险发现
F_LEVEL=()
F_MODULE=()
F_ID=()
F_TITLE=()
F_DETAIL=()
F_ADVICE=()
declare -A MOD_SEQ=()
HIGH_N=0; MED_N=0; LOW_N=0; INFO_N=0

# 检查项登记
CHK_ID=(); CHK_MOD=(); CHK_NAME=(); CHK_CMD=(); CHK_STATUS=()
CHK_OK_N=0; CHK_SKIP_N=0

# 全局信息（报告头）
INFO_IP="未知"
INFO_OS="未知"
INFO_OS_VER=""
INFO_KERNEL="未知"
INFO_ARCH="未知"
INFO_BOOT="未知"
INFO_UPTIME="未知"
INFO_CONTAINER="否"
INFO_CPU="未知"
INFO_MEM="未知"

IS_ROOT=0
IS_CONTAINER=0
HOST_SAFE_MSG=""
SKIP_WARN=""

# ============================== 输出/通用工具函数 ==============================
_ce() { # 颜色转义
  if [ "$USE_COLOR" -eq 1 ] && [ -t 1 ]; then printf '\033[%sm' "$1"; else printf ''; fi
}
C_RESET="$(_ce 0)"; C_RED="$(_ce 31)"; C_GRN="$(_ce 32)"; C_YEL="$(_ce 33)"
C_BLU="$(_ce 36)"; C_BOLD="$(_ce 1)"; C_GRY="$(_ce 90)"

say()  { [ "$QUIET" -eq 1 ] && return 0; printf '%s\n' "$*"; }
step() { [ "$QUIET" -eq 1 ] && return 0; printf '  %s[..]%s %s\n' "$C_GRY" "$C_RESET" "$*"; }
ok()   { [ "$QUIET" -eq 1 ] && return 0; printf '  %s[ OK ]%s %s\n' "$C_GRN" "$C_RESET" "$*"; }

have() { command -v "$1" >/dev/null 2>&1; }

# 净化控制字符，防止破坏报告结构
clean_text() { tr -d '\000-\010\013\014\016-\037\177' 2>/dev/null; }
# HTML 转义
esc_html() { clean_text | sed -e 's/&/\&amp;/g' -e 's/</\&lt;/g' -e 's/>/\&gt;/g'; }
# 单行化 + 压缩空白
one_line() { clean_text | tr '\n\r\t' '   ' | tr -s ' ' | cut -c1-300; }

# 文件 mtime（人类可读、epoch、是否近期）
file_mtime() { stat -c '%y' "$1" 2>/dev/null | cut -d. -f1; }
file_epoch() { stat -c '%Y' "$1" 2>/dev/null; }
file_size()  { stat -c '%s' "$1" 2>/dev/null; }
is_recent() { # $1=file $2=days
  local m now d="${2:-$WATCH_DAYS}"
  m="$(file_epoch "$1")" || return 1
  [ -z "$m" ] && return 1
  now="$(date +%s)"
  [ $(( now - m )) -lt $(( d * 86400 )) ]
}

# 运行命令并保存原始证据: capture <raw文件名> <超时秒> <命令字符串>
LAST_RC=0
capture() {
  local f="$1" t="$2" cmd="$3"
  local out="$RAW_DIR/$f"
  { printf '# CMD: %s\n' "$cmd"; printf '# TIME: %s\n' "$(date '+%F %T')"; } > "$out"
  printf '[%s] %s\n' "$(date '+%H:%M:%S')" "$cmd" >> "$CMD_LOG"
  if have timeout; then
    timeout "$t" bash -c "$cmd" >> "$out" 2>&1
  else
    bash -c "$cmd" >> "$out" 2>&1
  fi
  LAST_RC=$?
  if [ "$LAST_RC" -eq 124 ]; then
    printf '\n# [TIMEOUT] 命令执行超过 %s 秒被终止，输出可能不完整\n' "$t" >> "$out"
  fi
  return 0
}
# 读取 capture 产生的输出正文（去掉 2 行头）
raw_body() { tail -n +3 "$RAW_DIR/$1" 2>/dev/null; }

# 追加内容到证据文件（无头）
raw_add() { printf '%s\n' "$2" >> "$RAW_DIR/$1"; }

# 登记检查项: chk <编号> <检查项名称> <执行命令> [状态]
chk() {
  CHK_ID+=("$1"); CHK_MOD+=("${1%%-*}"); CHK_NAME+=("$2"); CHK_CMD+=("$3")
  if [ -n "${4:-}" ]; then CHK_STATUS+=("$4"); CHK_SKIP_N=$((CHK_SKIP_N + 1)); else CHK_STATUS+=("已执行"); CHK_OK_N=$((CHK_OK_N + 1)); fi
}

# 截断长文本（保留语义）: trim_str <文本> [最大行数]
trim_str() {
  local txt="$1" maxl="${2:-60}"
  [ -z "$txt" ] && { echo "（无输出）"; return 0; }
  printf '%s\n' "$txt" | awk -v n="$maxl" '
    NR <= n { if (length($0) > 400) print substr($0, 1, 400) " …[行过长已截断]"; else print; next }
    NR == n + 1 { print "…（内容较多已截断，完整内容见原始证据文件）" }'
}

# 风险发现登记: add_finding <HIGH|MEDIUM|LOW|INFO> <模块ID> <标题> <证据/详情> <处置建议>
add_finding() {
  local lvl="$1" mod="$2" title="$3" detail="$4" advice="$5"
  MOD_SEQ[$mod]=$(( ${MOD_SEQ[$mod]:-0} + 1 ))
  local id
  id="$(printf '%s-%03d' "$mod" "${MOD_SEQ[$mod]}")"
  detail="$(printf '%s\n' "$detail" | awk '!seen[$0]++' | awk 'NR<=70 { if (length($0)>400) print substr($0,1,400) " …[截断]"; else print; next } NR==71 { print "…（证据较多已截断，完整内容见原始证据文件）" }')"
  [ -z "$detail" ] && detail="（无）"
  F_LEVEL+=("$lvl"); F_MODULE+=("$mod"); F_ID+=("$id"); F_TITLE+=("$title"); F_DETAIL+=("$detail"); F_ADVICE+=("$advice")
  case "$lvl" in
    HIGH)   HIGH_N=$((HIGH_N + 1)) ;;
    MEDIUM) MED_N=$((MED_N + 1)) ;;
    LOW)    LOW_N=$((LOW_N + 1)) ;;
    *)      INFO_N=$((INFO_N + 1)) ;;
  esac
}

level_cn() { case "$1" in HIGH) echo "高危";; MEDIUM) echo "中危";; LOW) echo "低危";; *) echo "提示";; esac; }
# ============================== 用法与参数解析 ==============================
usage() {
  cat <<EOF
${BH_NAME} (${BH_EN}) v${BH_VER}

用法: bash $(basename "$0") [选项]

选项:
  -m, --mode <quick|standard|full>  排查模式（默认 standard）
                                       quick    快速模式（约 10~30 秒，跳过全盘扫描与完整性校验）
                                       standard 标准模式（约 1~3 分钟，推荐）
                                       full     深度模式（全盘近期变更扫描 + 更长超时）
  -o, --output <目录>               报告输出目录（默认当前目录；不可写时回退 /tmp）
  -l, --log-days <N>                日志/登录记录回溯天数（默认 7）
  -w, --watch-days <N>              近期变更文件回溯天数（默认 7）
  -d, --webroot <目录>              指定 Web 根目录做 Webshell 扫描（可多次指定；不指定则自动发现）
  -q, --quiet                       安静模式，仅输出最终摘要与报告路径
      --no-color                    关闭彩色输出
  -V, --version                     显示版本
  -h, --help                        显示本帮助

示例:
  sudo bash $(basename "$0")                              # 标准模式，报告输出到当前目录
  sudo bash $(basename "$0") -m quick                     # 快速排查
  sudo bash $(basename "$0") -m full -o /root/report      # 深度排查，指定输出目录
  sudo bash $(basename "$0") -d /data/www -d /opt/webapp   # 指定 Web 目录扫描 Webshell

说明:
  1. 工具为只读采集，不会修改主机上的任何配置与文件；
  2. 建议以 root 身份执行，非 root 运行时部分检查项将受限并在报告中注明；
  3. 排查完成后自动生成 report.html（主报告）、report.txt（文字摘要）、
     report.json（机器可读）以及 evidence/ 原始证据目录。
EOF
}

die() { echo "[错误] $*" >&2; exit 2; }

parse_args() {
  while [ $# -gt 0 ]; do
    case "$1" in
      -m|--mode)     [ $# -ge 2 ] || die "选项 $1 缺少参数"; MODE="$2"; shift 2 ;;
      --mode=*)      MODE="${1#*=}"; shift ;;
      -o|--output)   [ $# -ge 2 ] || die "选项 $1 缺少参数"; OUTPUT_DIR="$2"; shift 2 ;;
      --output=*)    OUTPUT_DIR="${1#*=}"; shift ;;
      -l|--log-days) [ $# -ge 2 ] || die "选项 $1 缺少参数"; LOG_DAYS="$2"; shift 2 ;;
      --log-days=*)  LOG_DAYS="${1#*=}"; shift ;;
      -w|--watch-days) [ $# -ge 2 ] || die "选项 $1 缺少参数"; WATCH_DAYS="$2"; shift 2 ;;
      --watch-days=*) WATCH_DAYS="${1#*=}"; shift ;;
      -d|--webroot)  [ $# -ge 2 ] || die "选项 $1 缺少参数"; USER_WEBROOTS+=("$2"); shift 2 ;;
      --webroot=*)   USER_WEBROOTS+=("${1#*=}"); shift ;;
      -q|--quiet)    QUIET=1; shift ;;
      --no-color)    USE_COLOR=0; shift ;;
      -V|--version)  echo "$BH_NAME v$BH_VER"; exit 0 ;;
      -h|--help)     usage; exit 0 ;;
      *)             echo "[错误] 未知选项: $1" >&2; echo "使用 --help 查看帮助" >&2; exit 2 ;;
    esac
  done
  case "$MODE" in quick|standard|full) ;; *) die "无效的模式: $MODE（可选 quick|standard|full）" ;; esac
  case "$LOG_DAYS"   in ''|*[!0-9]*) die "--log-days 必须为正整数" ;; esac
  case "$WATCH_DAYS" in ''|*[!0-9]*) die "--watch-days 必须为正整数" ;; esac
  [ "$LOG_DAYS" -ge 1 ] 2>/dev/null || LOG_DAYS=1
  [ "$WATCH_DAYS" -ge 1 ] 2>/dev/null || WATCH_DAYS=1
}

# ============================== 运行环境初始化 ==============================
init_run() {
  mkdir -p "$OUTPUT_DIR" 2>/dev/null
  RESULT_DIR="${OUTPUT_DIR%/}/bluehunt_${HOST_SAFE}_${RUN_TS}"
  if ! mkdir -p "$RESULT_DIR/evidence" 2>/dev/null; then
    OUTPUT_DIR="/tmp"
    RESULT_DIR="${OUTPUT_DIR}/bluehunt_${HOST_SAFE}_${RUN_TS}"
    mkdir -p "$RESULT_DIR/evidence" 2>/dev/null || die "无法创建输出目录: $RESULT_DIR"
  fi
  RAW_DIR="$RESULT_DIR/evidence"
  WORK_DIR="$RESULT_DIR/.work"
  mkdir -p "$WORK_DIR"
  CMD_LOG="$RESULT_DIR/commands.log"
  : > "$CMD_LOG"
  REPORT_HTML="$RESULT_DIR/report.html"
  REPORT_TXT="$RESULT_DIR/report.txt"
  REPORT_JSON="$RESULT_DIR/report.json"
  T_START="$(date +%s)"

  IS_ROOT=0
  [ "$(id -u 2>/dev/null || echo 1)" -eq 0 ] && IS_ROOT=1
  detect_env
}

detect_env() {
  # 发行版
  if [ -r /etc/os-release ]; then
    INFO_OS="$( . /etc/os-release 2>/dev/null; printf '%s' "${PRETTY_NAME:-${NAME:-Linux}}" )"
  elif [ -r /etc/redhat-release ]; then
    INFO_OS="$(cat /etc/redhat-release 2>/dev/null)"
  else
    INFO_OS="$(uname -s 2>/dev/null || echo Linux)"
  fi
  INFO_KERNEL="$(uname -r 2>/dev/null || echo 未知)"
  INFO_ARCH="$(uname -m 2>/dev/null || echo 未知)"
  INFO_BOOT="$(uptime -s 2>/dev/null || who -b 2>/dev/null | awk '{$1="";print}' | sed 's/^ *//')"
  [ -z "$INFO_BOOT" ] && INFO_BOOT="未知"
  INFO_UPTIME="$(uptime -p 2>/dev/null || uptime 2>/dev/null | sed 's/^ *//')"
  INFO_IP="$(hostname -I 2>/dev/null | awk '{print $1}')"
  [ -z "$INFO_IP" ] && INFO_IP="$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src"){print $(i+1); exit}}')"
  [ -z "$INFO_IP" ] && INFO_IP="未知"
  INFO_CPU="$(nproc 2>/dev/null || grep -c '^processor' /proc/cpuinfo 2>/dev/null) 核"
  local memkb
  memkb="$(awk '/^MemTotal:/{print $2}' /proc/meminfo 2>/dev/null)"
  if [ -n "$memkb" ]; then INFO_MEM="$(( memkb / 1024 )) MB"; else INFO_MEM="未知"; fi
  # 容器判断
  if [ -f /.dockerenv ] || [ -f /run/.containerenv ] || grep -qaE '(docker|kubepods|lxc|containerd)' /proc/1/cgroup 2>/dev/null; then
    IS_CONTAINER=1; INFO_CONTAINER="是（容器环境）"
  else
    IS_CONTAINER=0; INFO_CONTAINER="否（物理机/虚拟机）"
  fi
}

# ============================== 模块 SYS：系统基础信息 ==============================
mod_sys() {
  # SYS-01 主机与系统版本信息
  chk "SYS-01" "主机名、发行版、内核与当前用户信息" 'hostname; cat /etc/os-release; uname -a; id; uptime'
  capture "01_sys_info.txt" 10 'hostname; echo "---os-release---"; cat /etc/os-release 2>/dev/null; echo "---uname---"; uname -a; echo "---id---"; id; echo "---uptime---"; uptime; echo "---date---"; date "+%F %T %Z"'

  # SYS-02 资源、启动时间与磁盘使用率
  chk "SYS-02" "启动时间、内存、CPU 与磁盘使用情况" 'uptime -s; free -m; nproc; df -hT -l'
  capture "01_sys_resource.txt" 10 'uptime -s 2>/dev/null; echo "---mem---"; free -m 2>/dev/null; echo "---cpu---"; nproc 2>/dev/null; echo "---disk---"; df -hT -l 2>/dev/null | head -n 40'
  local dfull
  dfull="$(df -P -l 2>/dev/null | awk 'NR>1 && $5 ~ /%/ {v=$5; sub(/%/,"",v); if (v+0 >= 95) print $1"  "$6"  使用率 "$5"  剩余 "$4}')"
  if [ -n "$dfull" ]; then
    add_finding LOW SYS "磁盘分区使用率过高（≥95%）" "$dfull" "及时清理磁盘空间，避免系统日志、审计记录因磁盘写满而丢失，也避免影响业务。"
  fi

  # SYS-03 虚拟化/容器环境识别
  chk "SYS-03" "虚拟化与容器环境识别" 'systemd-detect-virt; cat /proc/1/cgroup; ls -la /.dockerenv /run/.containerenv'
  capture "01_sys_virt.txt" 10 'systemd-detect-virt 2>/dev/null; echo "---cgroup---"; head -n 5 /proc/1/cgroup 2>/dev/null; echo "---container-files---"; ls -la /.dockerenv /run/.containerenv 2>/dev/null; echo "---ip---"; hostname -I 2>/dev/null'
  if [ "$IS_CONTAINER" -eq 1 ]; then
    add_finding INFO SYS "当前处于容器环境" "检测到容器特征（/.dockerenv、/.containerenv 或 cgroup 含容器标识）。\n容器内可见的进程、内核模块、系统文件为容器命名空间视角，宿主机层面排查请在宿主机执行。" "如需完整排查宿主机，请在宿主机（或特权容器/节点）上执行本工具。"
  fi
}

# ============================== 模块 ACC：账号与认证安全 ==============================
mod_acc() {
  # ---------- ACC-01 账号枚举与 UID=0 检查 ----------
  chk "ACC-01" "账号枚举与 UID=0 特权账号检查" "awk -F: '{print \$1\":\"\$3\":\"\$6\":\"\$7}' /etc/passwd"
  capture "02_acc_passwd.txt" 10 'cat /etc/passwd'
  local pw_file="$RAW_DIR/02_acc_passwd.txt"
  local uid0 dup0 logins
  uid0="$(awk -F: 'NR>2 && $3==0 {print $1"  (UID=0, HOME="$6", SHELL="$7")"}' "$pw_file")"
  local bad0
  bad0="$(printf '%s\n' "$uid0" | grep -v '^root[[:space:]]' || true)"
  if [ -n "$bad0" ]; then
    add_finding HIGH ACC "发现 UID=0 的非常规特权账号" "$bad0" "立即核实该账号来源；非本人/非业务所需应立即锁定（usermod -L 账号）或删除，并排查其登录记录（last、/var/log/secure）及创建时间。"
  fi
  dup0="$(awk -F: 'NR>2 && $3==0 {print $1}' "$pw_file" | sort | uniq -c | awk '$1>1{print $2" × "$1}')"
  if [ -n "$dup0" ]; then
    add_finding HIGH ACC "存在多个 UID=0 的账号（重复 root 权限）" "$dup0" "核查 /etc/passwd 中所有 UID=0 账号，删除或修改异常账号 UID，并检查是否被植入后门账号。"
  fi
  logins="$(awk -F: 'NR>2 && $7 ~ /(^|\/)(bash|sh|zsh|dash|ksh|csh|tcsh|fish)$/ {printf "%-16s UID=%-6s HOME=%s\n", $1, $3, $6}' "$pw_file")"
  if [ -n "$logins" ]; then
    add_finding INFO ACC "可交互登录账号清单" "$logins" "请逐一确认上述账号均为业务或运维所需；对废弃账号及时锁定或删除，禁止多人共用账号。"
  fi

  # ---------- ACC-02 空口令与弱哈希 ----------
  local shadow_status=""
  [ -r /etc/shadow ] || shadow_status="跳过：当前用户无权限读取 /etc/shadow（建议 root 执行）"
  chk "ACC-02" "空口令账号与弱哈希算法检查" "awk -F: '(\$2==\"\"){print \$1}' /etc/shadow" "$shadow_status"
  capture "02_acc_shadow_meta.txt" 10 'ls -la /etc/shadow /etc/passwd /etc/group 2>/dev/null; echo "---"; awk -F: '\''{print $1 "\tlen=" length($2) "\tlastchg=" $3}'\'' /etc/shadow 2>/dev/null | head -n 80'
  if [ -r /etc/shadow ]; then
    local empty_pw weak_pw
    empty_pw="$(awk -F: '($2=="") {print $1}' /etc/shadow)"
    if [ -n "$empty_pw" ]; then
      add_finding HIGH ACC "发现空口令账号" "$empty_pw" "立即为该账号设置强口令（passwd 账号）或锁定账号；检查是否被用于登录（last、认证日志）。"
    fi
    weak_pw="$(awk -F: '$2 !~ /^[!*]/ && ($2 ~ /^\$1\$/ || (length($2) > 0 && length($2) < 60 && $2 !~ /^\$/)) {print $1"  (哈希长度="length($2)")"}' /etc/shadow)"
    if [ -n "$weak_pw" ]; then
      add_finding MEDIUM ACC "存在使用弱哈希算法（DES/MD5）的口令" "$weak_pw" "使用 passwd 或 chage 强制更新口令，使其使用 SHA-512 强哈希存储。"
    fi
  fi

  # ---------- ACC-03 账号文件近期变更与权限 ----------
  chk "ACC-03" "账号文件（passwd/shadow/group）变更时间与权限检查" "stat /etc/passwd /etc/shadow /etc/group; diff /etc/passwd- /etc/passwd"
  capture "02_acc_change.txt" 10 'stat -c "%y  %a  %U:%G  %n" /etc/passwd /etc/shadow /etc/group /etc/gshadow /etc/sudoers 2>/dev/null; echo "---passwd diff (passwd- vs passwd)---"; diff /etc/passwd- /etc/passwd 2>/dev/null | head -n 40; echo "---recent files in /etc---"; find /etc -maxdepth 1 -type f -mtime -'"$WATCH_DAYS"' -printf "%TY-%Tm-%Td %TH:%TM  %p\n" 2>/dev/null | sort | head -n 30'
  local chg_detail=""
  local f
  for f in /etc/passwd /etc/shadow /etc/group /etc/gshadow; do
    if [ -f "$f" ] && is_recent "$f" "$WATCH_DAYS"; then
      chg_detail="${chg_detail}$(printf '%-18s 修改时间: %s\n' "$f" "$(file_mtime "$f")")"
    fi
  done
  if [ -n "$chg_detail" ]; then
    local pdiff
    pdiff="$(diff /etc/passwd- /etc/passwd 2>/dev/null | grep '^[<>]' | head -n 15 || true)"
    add_finding MEDIUM ACC "账号文件在近 ${WATCH_DAYS} 天内被修改" "${chg_detail}${pdiff:+--- 相对 /etc/passwd- 的差异 ---
$pdiff}" "核实是否为正常的开户、改密、加组操作；若非运维操作，立即排查新增账号、提权变更及其登录记录。"
  fi
  if [ -r /etc/shadow ]; then
    local smode o_digit g_digit
    smode="$(stat -c '%a' /etc/shadow 2>/dev/null)"
    if [ -n "$smode" ]; then
      o_digit=$(( 10#$smode % 10 )); g_digit=$(( (10#$smode / 10) % 10 ))
      if [ $(( o_digit & 4 )) -ne 0 ]; then
        add_finding HIGH ACC "/etc/shadow 权限过宽（其他用户可读）" "当前权限: $(stat -c '%a %U:%G' /etc/shadow)" "立即执行 chmod 600 /etc/shadow（或 640 root:shadow），并检查是否已泄露。"
      elif [ $(( o_digit & 2 )) -ne 0 ] || [ $(( g_digit & 2 )) -ne 0 ]; then
        add_finding HIGH ACC "/etc/shadow 权限过宽（组或其他用户可写）" "当前权限: $(stat -c '%a %U:%G' /etc/shadow)" "立即执行 chmod 640 /etc/shadow 并确认属主为 root:root（或 root:shadow）。"
      fi
    fi
  fi

  # ---------- ACC-04 特权组与 sudo 配置 ----------
  chk "ACC-04" "特权组成员与 sudoers 配置检查" "grep -E '^(sudo|wheel|adm|root|docker|disk):' /etc/group; grep -rnE 'NOPASSWD|ALL=\(ALL' /etc/sudoers /etc/sudoers.d"
  capture "02_acc_sudo.txt" 10 'echo "---privileged groups---"; grep -E "^(sudo|wheel|adm|root|docker|disk|admin|lxd):" /etc/group 2>/dev/null; echo "---sudoers---"; grep -vE "^[[:space:]]*(#|$)" /etc/sudoers 2>/dev/null | head -n 60; echo "---sudoers.d---"; grep -rnE "NOPASSWD|ALL=\(ALL" /etc/sudoers /etc/sudoers.d 2>/dev/null | grep -vE ":[0-9]+:[[:space:]]*#" | head -n 60; echo "---sudoers mtime---"; stat -c "%y %a %n" /etc/sudoers /etc/sudoers.d/* 2>/dev/null'
  local nopw
  nopw="$(grep -rnE 'NOPASSWD' /etc/sudoers /etc/sudoers.d 2>/dev/null | grep -vE ':[0-9]+:[[:space:]]*#' | head -n 20 || true)"
  if [ -n "$nopw" ]; then
    add_finding MEDIUM ACC "发现 sudo 免密（NOPASSWD）配置" "$nopw" "确认该免密规则是否为业务所必需；攻击者获得普通账号后可借此直接提权，建议收窄授权范围或移除 NOPASSWD。"
  fi
  local sd_recent=""
  for f in /etc/sudoers /etc/sudoers.d/*; do
    [ -f "$f" ] || continue
    if is_recent "$f" "$WATCH_DAYS"; then sd_recent="${sd_recent}$(printf '%s  修改时间: %s\n' "$f" "$(file_mtime "$f")")"; fi
  done
  if [ -n "$sd_recent" ]; then
    add_finding MEDIUM ACC "sudoers 配置文件在近 ${WATCH_DAYS} 天内被修改" "$sd_recent" "核实是否为授权变更；检查新增条目是否授予了异常用户或异常命令的 root 权限。"
  fi
  local sd_ww
  sd_ww="$(find /etc/sudoers /etc/sudoers.d -maxdepth 1 -perm /022 2>/dev/null)"
  if [ -n "$sd_ww" ]; then
    add_finding HIGH ACC "sudoers 配置权限过宽（组或其他用户可写）" "$sd_ww" "立即修复权限：chmod 440 /etc/sudoers；chmod 440 /etc/sudoers.d/*，属主 root:root。"
  fi
  local dg
  dg="$(awk -F: '($1=="docker" || $1=="disk") && $4 != "" {print $1": "$4}' /etc/group 2>/dev/null)"
  if [ -n "$dg" ]; then
    add_finding LOW ACC "存在 docker/disk 特权组成员" "$dg" "docker 组、disk 组成员可挂载宿主文件系统，等价于 root 权限；请确认成员均为必要运维人员。"
  fi

  # ---------- ACC-05 PAM 后门检查 ----------
  chk "ACC-05" "PAM 配置异常引用与近期修改检查" "grep -rnE 'pam_(exec|script)' /etc/pam.d /etc/security; find /etc/pam.d /lib/security -mtime -$WATCH_DAYS"
  capture "02_acc_pam.txt" 15 'grep -rnE "pam_(exec|script)" /etc/pam.d /etc/security 2>/dev/null | grep -vE "^[^:]+:[0-9]+:[[:space:]]*#" | head -n 30; echo "---recent pam files---"; find /etc/pam.d /etc/security -type f -mtime -'"$WATCH_DAYS"' 2>/dev/null | head -n 40; echo "---recent pam modules---"; find /lib/security /lib64/security /usr/lib/security /usr/lib/x86_64-linux-gnu/security /usr/lib/aarch64-linux-gnu/security -maxdepth 1 -type f -mtime -'"$WATCH_DAYS"' 2>/dev/null | head -n 40'
  local pam_exec
  pam_exec="$(grep -rnE 'pam_(exec|script)' /etc/pam.d /etc/security 2>/dev/null | grep -vE '^[^:]+:[0-9]+:[[:space:]]*#' | head -n 20 || true)"
  if [ -n "$pam_exec" ]; then
    add_finding MEDIUM ACC "PAM 配置引用了 pam_exec/pam_script 等可执行模块" "$pam_exec" "PAM 可通过外部脚本实现认证后门；请核实该配置是否由正规软件（如 sshd 会话审计）安装，否则立即移除并排查。"
  fi
  local pam_rec
  pam_rec="$(find /etc/pam.d /etc/security /lib/security /lib64/security /usr/lib/security /usr/lib/x86_64-linux-gnu/security /usr/lib/aarch64-linux-gnu/security -maxdepth 1 -type f -mtime -"$WATCH_DAYS" 2>/dev/null | head -n 30)"
  if [ -n "$pam_rec" ]; then
    add_finding MEDIUM ACC "PAM 配置或认证模块在近 ${WATCH_DAYS} 天内被修改" "$pam_rec" "PAM 模块被替换是常见的认证绕过/留后门手法；请与软件包校验（rpm -Vf / dpkg -V）确认是否为正常升级。"
  fi

  # ---------- ACC-06 SSH 授权公钥与 .ssh 目录检查 ----------
  chk "ACC-06" "SSH 授权公钥（authorized_keys）与 ~/.ssh 配置检查" 'cat /root/.ssh/authorized_keys /home/*/.ssh/authorized_keys; ls -la ~/.ssh'
  capture "02_acc_sshkeys.txt" 15 'for h in /root /home/*; do [ -d "$h/.ssh" ] || continue; echo "=== $h/.ssh ==="; ls -la "$h/.ssh" 2>/dev/null; for f in "$h/.ssh/authorized_keys" "$h/.ssh/authorized_keys2" "$h/.ssh/rc" "$h/.ssh/config"; do [ -f "$f" ] && { echo "--- $f (mtime: $(stat -c %y "$f" 2>/dev/null)) ---"; cut -c1-300 "$f" 2>/dev/null | head -n 30; }; done; done'
  local keys_report="" key_total=0 key_files=0 recent_keys="" cmd_keys="" sshrc_f="" badperm=""
  local u home kf
  while IFS=: read -r u home; do
    [ -d "$home/.ssh" ] || continue
    for kf in "$home/.ssh/authorized_keys" "$home/.ssh/authorized_keys2"; do
      [ -f "$kf" ] || continue
      local cnt
      cnt="$(grep -cvE '^[[:space:]]*(#|$)' "$kf" 2>/dev/null || echo 0)"
      if [ "$cnt" -gt 0 ] 2>/dev/null; then
        key_total=$((key_total + cnt)); key_files=$((key_files + 1))
        keys_report="${keys_report}${keys_report:+
}[$kf]  用户=$u  公钥数=$cnt  修改时间=$(file_mtime "$kf")
$(grep -vE '^[[:space:]]*(#|$)' "$kf" 2>/dev/null | awk '{ if (length($0)>220) print substr($0,1,220)" …"; else print }' | head -n 10)"
      fi
      if [ -s "$kf" ] && is_recent "$kf" "$WATCH_DAYS"; then
        recent_keys="${recent_keys}${kf}  (用户=$u, 修改时间=$(file_mtime "$kf"))"$'\n'
      fi
      if grep -qE '(^|[[:space:],])command=' "$kf" 2>/dev/null; then
        cmd_keys="${cmd_keys}${kf}: $(grep -nE '(^|[[:space:],])command=' "$kf" 2>/dev/null | head -n 3 | cut -c1-260)"$'\n'
      fi
      local kperm
      kperm="$(stat -c '%a' "$kf" 2>/dev/null)"
      if [ -n "$kperm" ]; then
        io=$(( 10#$kperm % 10 )); go=$(( (10#$kperm / 10) % 10 ))
        if [ $(( io & 2 )) -ne 0 ] || [ $(( go & 2 )) -ne 0 ]; then
          badperm="${badperm}${kf}  权限=$kperm（组/其他用户可写）"$'\n'
        fi
      fi
    done
    if [ -f "$home/.ssh/rc" ]; then
      sshrc_f="${sshrc_f}$home/.ssh/rc  (修改时间=$(file_mtime "$home/.ssh/rc"), 属主=$(stat -c '%U' "$home/.ssh/rc" 2>/dev/null))"$'\n'
    fi
  done < <(awk -F: '$6 ~ /^\// {print $1":"$6}' /etc/passwd 2>/dev/null | sort -u -t: -k2,2)

  if [ "$key_total" -gt 0 ]; then
    add_finding INFO ACC "发现 SSH 授权公钥（共 ${key_files} 个文件 / ${key_total} 条公钥）" "$keys_report" "请逐一核对公钥注释、指纹与所属人员；对非本人/非运维的公钥立即删除，并排查对应时间段的登录与操作记录。"
  fi
  if [ -n "$recent_keys" ]; then
    add_finding MEDIUM ACC "SSH 授权公钥文件在近 ${WATCH_DAYS} 天内被修改" "$recent_keys" "authorized_keys 被写入新公钥是攻击者常见的持久化手法；请确认是否本人操作，否则删除新增公钥并排查入侵途径。"
  fi
  if [ -n "$cmd_keys" ]; then
    add_finding MEDIUM ACC "authorized_keys 中存在强制命令（command=）选项" "$cmd_keys" "核实该受限公钥用途；攻击者可利用 command= 执行指定程序实现持久化。"
  fi
  if [ -n "$badperm" ]; then
    add_finding MEDIUM ACC "SSH 授权公钥文件权限过宽" "$badperm" "执行 chmod 600 authorized_keys；chmod 700 ~/.ssh。权限过宽可能被其他用户篡改。"
  fi
  if [ -n "$sshrc_f" ]; then
    add_finding MEDIUM ACC "发现 ~/.ssh/rc 文件（登录时自动执行）" "$sshrc_f" "检查 ~/.ssh/rc 内容是否可信；该文件会在 SSH 登录时执行，常被用于持久化。"
  fi

  # ---------- ACC-07 登录记录分析 ----------
  chk "ACC-07" "近期登录成功/失败记录分析（last / lastb / who / lastlog）" 'last -w -n 25; lastb -w -n 15; who -u; lastlog'
  capture "02_acc_logins.txt" 20 'echo "---last---"; last -w -n 25 2>/dev/null; echo "---lastb---"; lastb -w -n 15 2>/dev/null; echo "---who---"; who -u 2>/dev/null; echo "---lastlog---"; lastlog 2>/dev/null | grep -v "Never logged in" | tail -n 20'
  local root_login
  root_login="$(last -w -n 80 root 2>/dev/null | grep -vE '^(wtmp|btmp|$)' | head -n 8)"
  if [ -n "$root_login" ]; then
    add_finding INFO ACC "root 账号近期成功登录记录" "$root_login" "确认 root 远程登录均来自可信运维来源；建议限制 root 直接 SSH 登录，改用普通账号 + sudo。"
  fi
  local btmp_fails btmp_ips
  btmp_fails="$(lastb -w -n 200 2>/dev/null | grep -vE '^(btmp|$)' | wc -l | tr -d ' ')"
  if [ "${btmp_fails:-0}" -gt 0 ] 2>/dev/null; then
    btmp_ips="$(lastb -w -n 200 2>/dev/null | awk 'NF>=3 {print $3}' | grep -vE '^(ssh:notty|.*:.*)$' | sort | uniq -c | sort -rn | head -n 5)"
    [ -z "$btmp_ips" ] && btmp_ips="$(lastb -w -n 200 2>/dev/null | awk 'NF>=3 {print $3}' | sort | uniq -c | sort -rn | head -n 5)"
    add_finding LOW ACC "存在 SSH 登录失败记录（近 ${LOG_DAYS} 天日志窗口）" "lastb 记录到 ${btmp_fails} 条失败登录（最多展示 200 条统计），来源 Top:\n${btmp_ips:-（无法解析来源）}" "如主机暴露于互联网属于常见扫描爆破；若某来源在失败后出现成功登录，请重点核查。建议收敛暴露面、限制来源 IP、禁用口令登录。"
  fi
  local cur_sess
  cur_sess="$(who -u 2>/dev/null | head -n 15)"
  if [ -n "$cur_sess" ]; then
    add_finding INFO ACC "当前在线登录会话" "$cur_sess" "确认当前在线会话均为已知运维人员；发现陌生会话立即核实并断开（pkill -KILL -t 终端）。"
  fi

  # ---------- ACC-08 主机信任关系 ----------
  chk "ACC-08" "主机信任配置（.rhosts / hosts.equiv）检查" 'ls -la /etc/hosts.equiv /root/.rhosts /home/*/.rhosts 2>/dev/null'
  capture "02_acc_rhosts.txt" 10 'ls -la /etc/hosts.equiv /root/.rhosts /home/*/.rhosts ~/.rhosts 2>/dev/null; echo "---content---"; cat /etc/hosts.equiv /root/.rhosts /home/*/.rhosts 2>/dev/null'
  local rhosts
  rhosts="$(ls /etc/hosts.equiv /root/.rhosts /home/*/.rhosts 2>/dev/null | head -n 20)"
  if [ -n "$rhosts" ]; then
    add_finding MEDIUM ACC "发现主机信任关系配置文件（.rhosts / hosts.equiv）" "${rhosts}" "此类文件允许无口令信任登录，若非历史业务必须，建议删除并检查 PAM 中 pam_rhosts 配置。"
  fi
}
# 读取指定 PID 的完整命令行（空格连接）
pid_cmd() { tr '\0' ' ' < "/proc/$1/cmdline" 2>/dev/null | cut -c1-240; }

# ============================== 模块 PRO：进程与内核 ==============================
mod_pro() {
  # ---------- PRO-01 进程快照 ----------
  chk "PRO-01" "进程快照采集与 CPU/内存占用 TOP 进程" 'ps -eww -eo pid,ppid,user,uid,stat,lstart,etime,pcpu,pmem,rss,args --sort=-pcpu'
  capture "03_proc_snapshot.txt" 15 'ps -eww -eo pid,ppid,user,uid,stat,lstart,etime,pcpu,pmem,rss,args --sort=-pcpu 2>/dev/null | head -n 120'
  ps -eww -eo pid,user,args --no-headers > "$WORK_DIR/ps_all.txt" 2>/dev/null || : > "$WORK_DIR/ps_all.txt"

  # ---------- PRO-02 可疑命令行特征 ----------
  chk "PRO-02" "可疑进程命令行特征匹配（反弹 Shell / 挖矿 / 下载执行 / 隧道代理 / 扫描工具）" "ps -eww -eo pid,user,args | grep -Ei '<反弹Shell|挖矿|下载执行|隧道|扫描工具 特征正则>'"
  local psfile="$WORK_DIR/ps_all.txt"
  local HIGHPAT SHMPAT TMPPAT MEDPAT hit
  HIGHPAT='bash -i.*(/dev/tcp|/dev/udp)|/dev/(tcp|udp)/[0-9a-zA-Z]|(^|/)(nc|ncat|netcat)[[:space:]].*( -e | -c |--exec)|socat.*(exec:|EXEC:)|mkfifo.*(nc|ncat|/tmp|/dev/shm)|(python|perl|ruby|php)[0-9.]*[[:space:]].*(socket\.socket|fsockopen|IO::Socket|TCPSocket)|xmrig|minerd|cpuminer|kinsing|kdevtmpfsi|watchdogs[0-9]|ddgs[0-9]|kworkerds|sysrv|stratum\+tcp|nanopool|minexmr|supportxmr|cryptonight|(curl|wget)[[:space:]].*\|[[:space:]]*(/usr/bin/|/bin/)?(ba|z|da)?sh|base64[[:space:]]+-[dD].*\|[[:space:]]*(ba|z|da)?sh'
  SHMPAT='(^|/)(sh|bash|dash|python[0-9.]*|perl|php)[[:space:]]+[^ ]*/dev/shm/'
  TMPPAT='(^|/)(sh|bash|dash|python[0-9.]*|perl|php)[[:space:]]+/[^ ]*(tmp/|var/tmp/)[^ ]*'
  MEDPAT='(^|/)(nmap|masscan|fscan|frpc|frps|chisel|ngrok|iodine|dnscat2?|proxychains[0-9]*|hydra|sqlmap|xray|nuclei|goby|lcx|pystinger|regeorg|venom|mimikatz|procdump|psexec|meterpreter|beacon|teamserver)([[:space:]]|$)|(^|/)(nc|ncat|netcat|socat|telnet)[[:space:]]|(^|/)ssh[[:space:]].*(-[RLD][[:space:]]|-[RLD][0-9]|-[RLD][^ ]*:)|nohup[[:space:]].*/(tmp|var/tmp|dev/shm)/|chmod[[:space:]]+([ugo]*\+s|4[0-7]{3})|chattr[[:space:]]+\+i|history[[:space:]]+-c|unset[[:space:]]+HISTFILE'

  hit="$(grep -Ei "$HIGHPAT" "$psfile" 2>/dev/null | grep -v 'bluehunt' | head -n 25 || true)"
  if [ -n "$hit" ]; then
    add_finding HIGH PRO "进程命令行命中高危特征（反弹 Shell / 挖矿 / 下载后执行）" "$hit" "立即确认进程归属与父子关系（ps -ef --forest，或 pstree -p <PID>）；保留现场（/proc/<PID>/exe、cmdline、cwd、网络连接），随后终止进程、封禁外联 IP 并排查入口。"
  fi
  hit="$(grep -Ei "$SHMPAT" "$psfile" 2>/dev/null | grep -v 'bluehunt' | head -n 20 || true)"
  if [ -n "$hit" ]; then
    add_finding HIGH PRO "发现解释器执行 /dev/shm 下的脚本" "$hit" "/dev/shm 为内存文件系统，常被用于无文件落地恶意脚本；请立即提取该脚本、确认来源并终止对应进程。"
  fi
  hit="$(grep -Ei "$TMPPAT" "$psfile" 2>/dev/null | grep -v 'bluehunt' | head -n 20 || true)"
  if [ -n "$hit" ]; then
    add_finding MEDIUM PRO "发现解释器执行临时目录（/tmp、/var/tmp）下的脚本" "$hit" "核实是否为运维临时脚本；否则提取脚本内容并排查写入来源及执行记录。"
  fi
  hit="$(grep -Ei "$MEDPAT" "$psfile" 2>/dev/null | grep -v 'bluehunt' | grep -vE 'grep -Ei' | head -n 25 || true)"
  if [ -n "$hit" ]; then
    add_finding MEDIUM PRO "进程命令行命中可疑工具特征（网络工具 / 隧道代理 / 扫描渗透 / 权限篡改）" "$hit" "逐条确认进程用途与启动者；非授权工具应立即终止并保留样本，重点排查是否已被用于内网横向或数据外传。"
  fi

  # ---------- PRO-03 进程可执行文件与工作目录异常 ----------
  chk "PRO-03" "进程可执行文件（exe）与工作目录异常检查：已删除 / memfd / 临时目录 / 内核线程伪装" 'ls -l /proc/[0-9]*/exe; ls -l /proc/[0-9]*/cwd'
  capture "03_proc_exe.txt" 15 'ls -l /proc/[0-9]*/exe 2>/dev/null | grep -- "->" | head -n 400; echo "---cwd---"; ls -l /proc/[0-9]*/cwd 2>/dev/null | grep -- "->" | head -n 400'
  local exetsv="$WORK_DIR/exe.tsv" cwdtsv="$WORK_DIR/cwd.tsv"
  ls -l /proc/[0-9]*/exe 2>/dev/null | awk '/ -> / {
      if (match($0, /\/proc\/[0-9]+\/exe/)) {
        p = substr($0, RSTART + 6, RLENGTH - 10);
        t = $0; sub(/^.* -> /, "", t);
        print p "\t" t;
      }
    }' > "$exetsv"
  ls -l /proc/[0-9]*/cwd 2>/dev/null | awk '/ -> / {
      if (match($0, /\/proc\/[0-9]+\/cwd/)) {
        p = substr($0, RSTART + 6, RLENGTH - 10);
        t = $0; sub(/^.* -> /, "", t);
        print p "\t" t;
      }
    }' > "$cwdtsv"
  local del_l="" mem_l="" tmp_l="" home_l="" spoof_l="" cwd_l=""
  local pid tgt path comm
  while IFS=$'\t' read -r pid tgt; do
    [ -n "$pid" ] || continue
    case "$tgt" in
      *' (deleted)')
        path="${tgt% (deleted)}"
        del_l="${del_l}${del_l:+
}PID=$pid  EXE=$path  CMD=$(pid_cmd "$pid")"
        ;;
      /memfd:*|*'/memfd:'*)
        mem_l="${mem_l}${mem_l:+
}PID=$pid  EXE=$tgt  CMD=$(pid_cmd "$pid")"
        ;;
      /tmp/*|/var/tmp/*|/dev/shm/*)
        tmp_l="${tmp_l}${tmp_l:+
}PID=$pid  EXE=$tgt  CMD=$(pid_cmd "$pid")"
        ;;
      /home/*|/root/*|/var/www/*|/srv/*|/var/spool/*)
        home_l="${home_l}${home_l:+
}PID=$pid  EXE=$tgt  CMD=$(pid_cmd "$pid")"
        ;;
    esac
    comm="$(cat "/proc/$pid/comm" 2>/dev/null)"
    case "$comm" in
      kworker*|ksoftirqd*|migration*|rcu_*|rcub*|rcus*|watchdog*|kswapd*|kthreadd*|khelper*|kblockd*|khubd*|jbd2*)
        spoof_l="${spoof_l}${spoof_l:+
}PID=$pid  COMM=$comm  EXE=$tgt  CMD=$(pid_cmd "$pid")" ;;
    esac
  done < "$exetsv"
  while IFS=$'\t' read -r pid tgt; do
    [ -n "$pid" ] || continue
    case "$tgt" in
      /tmp/*|/var/tmp/*|/dev/shm/*)
        cwd_l="${cwd_l}${cwd_l:+
}PID=$pid  CWD=$tgt  CMD=$(pid_cmd "$pid")" ;;
    esac
  done < "$cwdtsv"

  if [ -n "$tmp_l" ]; then
    add_finding HIGH PRO "发现运行在临时目录（/tmp、/var/tmp、/dev/shm）的可执行进程" "$tmp_l" "正常业务进程不应从临时目录运行；请立即提取样本（cp /proc/<PID>/exe）、留存证据并终止进程，追踪其落地方式。"
  fi
  if [ -n "$mem_l" ]; then
    add_finding HIGH PRO "发现基于内存文件（memfd）运行的无文件进程" "$mem_l" "memfd 无文件落地是高级攻击常见手法；请立即 dump 进程内存与命令行、保存 /proc/<PID> 关键信息，再终止进程并排查入口。"
  fi
  if [ -n "$spoof_l" ]; then
    add_finding HIGH PRO "发现进程名伪装为内核线程" "$spoof_l" "内核线程不应存在用户态可执行文件；该进程高度可疑，请立即隔离取证（/proc/<PID>/exe、maps、内存）后终止。"
  fi
  if [ -n "$del_l" ]; then
    add_finding MEDIUM PRO "存在可执行文件已被删除的运行中进程" "$del_l" "程序文件被删除但进程仍驻留，常见于恶意样本或未重启的软件升级；请通过 /proc/<PID>/exe 备份样本，确认来源后再终止。"
  fi
  if [ -n "$home_l" ]; then
    add_finding MEDIUM PRO "存在从用户目录或 Web 目录运行的进程" "$home_l" "确认该进程是否为业务程序；Web 目录、用户目录下的可执行进程常与 Webshell 落地或提权利用相关。"
  fi
  if [ -n "$cwd_l" ]; then
    add_finding LOW PRO "存在工作目录位于临时目录的进程" "$cwd_l" "结合进程来源与启动时间确认是否为正常运维脚本；异常时进一步检查其打开的文件与网络连接（ls -l /proc/<PID>/fd）。"
  fi

  # ---------- PRO-04 进程环境变量 ----------
  chk "PRO-04" "进程环境变量异常检查（LD_PRELOAD / BASH_ENV / HISTFILE 篡改）" 'grep -al "LD_PRELOAD=" /proc/[0-9]*/environ; grep -al "HISTFILE=/dev/null" /proc/[0-9]*/environ'
  capture "03_proc_environ.txt" 15 'for k in LD_PRELOAD= BASH_ENV= HISTFILE=/dev/null HISTSIZE=0; do echo "--- $k ---"; grep -al "$k" /proc/[0-9]*/environ 2>/dev/null | head -n 30; done'
  local epids e_l preload_l hist_l
  e_l=""; hist_l=""
  for epids in $(grep -al 'LD_PRELOAD=\|BASH_ENV=' /proc/[0-9]*/environ 2>/dev/null | head -n 30); do
    pid="${epids#/proc/}"; pid="${pid%/environ}"
    e_l="${e_l}${e_l:+
}PID=$pid  $(tr '\0' '\n' < "$epids" 2>/dev/null | grep -E '^(LD_PRELOAD|BASH_ENV)=' | head -n 2 | tr '\n' ' ')  CMD=$(pid_cmd "$pid")"
  done
  for epids in $(grep -al 'HISTFILE=/dev/null\|HISTSIZE=0' /proc/[0-9]*/environ 2>/dev/null | head -n 30); do
    pid="${epids#/proc/}"; pid="${pid%/environ}"
    hist_l="${hist_l}${hist_l:+
}PID=$pid  $(tr '\0' '\n' < "$epids" 2>/dev/null | grep -E '^(HISTFILE|HISTSIZE)=' | head -n 2 | tr '\n' ' ')  CMD=$(pid_cmd "$pid")"
  done
  if [ -n "$e_l" ]; then
    add_finding HIGH PRO "进程环境变量存在 LD_PRELOAD / BASH_ENV 注入特征" "$e_l" "LD_PRELOAD/BASH_ENV 可劫持动态库或启动脚本，是常见的用户态后门手法；请立即核查对应库文件与启动来源，并排查 /etc/ld.so.preload。"
  fi
  if [ -n "$hist_l" ]; then
    add_finding MEDIUM PRO "发现进程禁用了命令历史记录（HISTFILE=/dev/null 或 HISTSIZE=0）" "$hist_l" "确认是否为用户主动设置的正常习惯；若非常规，请重点排查该会话执行过的操作。"
  fi

  # ---------- PRO-05 内核模块 ----------
  chk "PRO-05" "内核模块（lsmod）异常检查" 'lsmod; grep -Ei "rootkit|diamorphine|reptile|knark|...（Rootkit 模块名）" /proc/modules'
  capture "03_proc_lsmod.txt" 10 'lsmod 2>/dev/null; echo "---suspicious match---"; grep -Ei "diamorphine|rootkit|hideme|reptile|knark|adore|scmkit|kbeast|suterusu|beurk|cleanfd|ephialtes|m0dule|the_hammer|weaver|enyelkm|azazel|bdvl|vlany|jynx|umbreon" /proc/modules 2>/dev/null'
  local kmod_hit
  kmod_hit="$(grep -Ei 'diamorphine|rootkit|hideme|reptile|knark|adore|scmkit|kbeast|suterusu|beurk|cleanfd|ephialtes|m0dule|the_hammer|weaver|enyelkm|azazel|bdvl|vlany|jynx|umbreon' /proc/modules 2>/dev/null | head -n 20)"
  if [ -n "$kmod_hit" ]; then
    add_finding HIGH PRO "内核模块命中 Rootkit 特征名称" "$kmod_hit" "高度疑似内核态 Rootkit；建议立即离线取证或重启进入救援环境排查，切勿在原机继续操作以免痕迹被清除。"
  fi

  # ---------- PRO-06 内核关键参数 ----------
  chk "PRO-06" "内核关键参数检查（core_pattern / modprobe 劫持）" 'cat /proc/sys/kernel/core_pattern /proc/sys/kernel/modprobe /proc/sys/kernel/randomize_va_space'
  capture "03_proc_kernel.txt" 5 'echo "core_pattern=$(cat /proc/sys/kernel/core_pattern 2>/dev/null)"; echo "modprobe=$(cat /proc/sys/kernel/modprobe 2>/dev/null)"; echo "randomize_va_space=$(cat /proc/sys/kernel/randomize_va_space 2>/dev/null)"; echo "modules_disabled=$(cat /proc/sys/kernel/modules_disabled 2>/dev/null)"; echo "kptr_restrict=$(cat /proc/sys/kernel/kptr_restrict 2>/dev/null)"'
  local cp
  cp="$(cat /proc/sys/kernel/core_pattern 2>/dev/null)"
  case "$cp" in
    \|*)
      add_finding HIGH PRO "内核 core_pattern 被设置为管道程序" "core_pattern=$cp" "core_pattern 以管道符开头时，进程崩溃会以 root 执行指定程序，常被用于本地提权后门；请立即改回普通路径（如 core）并追溯修改来源。" ;;
  esac
  local mp
  mp="$(cat /proc/sys/kernel/modprobe 2>/dev/null)"
  case "$mp" in
    ''|/sbin/modprobe|/usr/sbin/modprobe|/bin/modprobe|/usr/bin/modprobe) ;;
    *)
      add_finding MEDIUM PRO "内核 modprobe 路径异常" "modprobe=$mp" "modprobe 指向非标准路径时可被用于劫持模块加载执行任意命令；请核实并恢复为 /sbin/modprobe。" ;;
  esac
}

# ============================== 模块 NET：网络连接与端口 ==============================
# 解析监听端口 -> $WORK_DIR/listen.tsv: proto<TAB>addr<TAB>port<TAB>proc(name/pid)
parse_listen() {
  local src="$RAW_DIR/04_net_listen.txt" out="$WORK_DIR/listen.tsv"
  : > "$out"
  if grep -q '^NO_TOOL' "$src" 2>/dev/null; then return 1; fi
  tail -n +3 "$src" | while IFS= read -r line; do
    set -- $line
    [ $# -ge 4 ] || continue
    local proto="$1" rest="" state="$2" laddr="" proc=""
    case "$proto" in tcp|udp|tcp6|udp6) ;; *) continue ;; esac
    case "$state" in
      LISTEN|UNCONN|ESTAB|SYN-SENT|SYN-RECV|FIN-WAIT-1|FIN-WAIT-2|TIME-WAIT|CLOSE-WAIT|LAST-ACK|CLOSING|CLOSED|UNKNOWN)
        # ss 格式: proto state recv send local peer proc...
        laddr="$5"; rest="${*:7}"
        proc="$(printf '%s' "$rest" | sed -nE 's/.*\("([^"]*)",pid=([0-9]+).*/\1\/\2/p')"
        ;;
      *)
        # netstat 格式: proto recv send local foreign state pid/program
        laddr="$4"
        if printf '%s' "${6:-}" | grep -qE '^[0-9]+/'; then proc="$6"; else proc="${7:-}"; fi
        if printf '%s' "$proc" | grep -qE '^[0-9]+/'; then
          proc="${proc#*/}/${proc%%/*}"
        fi
        ;;
    esac
    [ -z "$laddr" ] && continue
    local addr port
    port="${laddr##*:}"
    addr="${laddr%:*}"
    case "$port" in ''|*[!0-9]*) continue ;; esac
    printf '%s\t%s\t%s\t%s\n' "$proto" "$addr" "$port" "${proc:--}" >> "$out"
  done
  return 0
}

# 解析已建立连接 -> $WORK_DIR/conn.tsv: proto<TAB>local<TAB>remote<TAB>proc
parse_conn() {
  local src="$RAW_DIR/04_net_conn.txt" out="$WORK_DIR/conn.tsv"
  : > "$out"
  if grep -q '^NO_TOOL' "$src" 2>/dev/null; then return 1; fi
  tail -n +3 "$src" | while IFS= read -r line; do
    set -- $line
    [ $# -ge 4 ] || continue
    local proto="tcp" laddr="" raddr="" proc="" rest=""
    if printf '%s' "$1" | grep -qE '^[0-9]+$'; then
      # ss -tanp state established 无 State 列: recv send local peer proc...
      laddr="$3"; raddr="$4"; rest="${*:5}"
      proc="$(printf '%s' "$rest" | sed -nE 's/.*\("([^"]*)",pid=([0-9]+).*/\1\/\2/p')"
    elif [ "$1" = "tcp" ] || [ "$1" = "tcp6" ] || [ "$1" = "udp" ] || [ "$1" = "udp6" ]; then
      # netstat: proto recv send local foreign state prog...
      [ "${6:-}" = "ESTABLISHED" ] || [ "${6:-}" = "ESTAB" ] || continue
      laddr="$4"; raddr="$5"; proc="${7:--}"
      if printf '%s' "$proc" | grep -qE '^[0-9]+/'; then proc="${proc#*/}/${proc%%/*}"; fi
    else
      continue
    fi
    [ -z "$laddr" ] || [ -z "$raddr" ] && continue
    printf '%s\t%s\t%s\t%s\n' "$proto" "$laddr" "$raddr" "${proc:--}" >> "$out"
  done
  return 0
}

is_private_ip() {
  local ip="$1"
  ip="${ip#[}"; ip="${ip%]}"; ip="${ip#::ffff:}"
  case "$ip" in
    10.*|127.*|192.168.*|169.254.*|0.0.0.0|'*'|::|::1|fe80:*|fc00:*|fd*|100.6[4-9].*|100.[7-9][0-9].*|100.1[01][0-9].*|100.12[0-7].*) return 0 ;;
    172.1[6-9].*|172.2[0-9].*|172.3[0-1].*) return 0 ;;
    *) return 1 ;;
  esac
}

mod_net() {
  # ---------- NET-01 监听端口 ----------
  local st=""
  if ! have ss && ! have netstat; then st="跳过：系统既无 ss 也无 netstat 命令"; fi
  chk "NET-01" "监听端口与所属进程检查" 'ss -tulnp   # 无 ss 时自动回退 netstat -tulnp' "$st"
  capture "04_net_listen.txt" 15 'if command -v ss >/dev/null 2>&1; then ss -tulnp 2>/dev/null; elif command -v netstat >/dev/null 2>&1; then netstat -tulnp 2>/dev/null; else echo NO_TOOL; fi'
  if [ -z "$st" ] && parse_listen; then
    local ext_l="" hp_l="" interp_l="" nlisten=0
    local proto addr port proc pname
    while IFS=$'\t' read -r proto addr port proc; do
      nlisten=$((nlisten + 1))
      pname="${proc%%/*}"
      case "$addr" in
        0.0.0.0|'*'|'[::]'|::|'[::ffff:0.0.0.0]'|'')
          ext_l="${ext_l}$(printf '%s %s %s  %s' "$proto" "$addr" "$port" "$proc")"$'\n' ;;
      esac
      case " 1337 31337 4444 5555 6666 6667 12345 54321 23456 1234 2345 7777 8899 9001 9999 40001 12333 " in
        *" $port "*) hp_l="${hp_l}$(printf '%s %s:%s  进程=%s' "$proto" "$addr" "$port" "$proc")"$'\n' ;;
      esac
      case "$pname" in
        bash|sh|dash|zsh|ksh|nc|ncat|netcat|socat|python|python2|python3|perl|php|php-fpm|ruby)
          interp_l="${interp_l}$(printf '%s %s:%s  进程=%s' "$proto" "$addr" "$port" "$proc")"$'\n' ;;
      esac
    done < "$WORK_DIR/listen.tsv"
    if [ "$nlisten" -gt 0 ]; then
      raw_add "04_net_listen_summary.txt" "监听条目总数: $nlisten
--- 对外监听 ---
$ext_l
--- 高危端口 ---
$hp_l
--- 解释器监听 ---
$interp_l"
    fi
    if [ -n "$ext_l" ]; then
      add_finding INFO NET "对外监听端口清单（共 ${nlisten} 条监听）" "$(printf '%s' "$ext_l" | head -n 40)" "请逐项确认监听端口与业务用途匹配；非业务端口应关闭，新增或陌生端口重点核查所属进程。"
    fi
    if [ -n "$hp_l" ]; then
      add_finding MEDIUM NET "监听端口命中常见后门/远控端口" "$hp_l" "核实对应服务是否为已知业务；如非业务，立即确认所属进程并终止，排查是否为反弹 Shell、远控木马或代理工具。"
    fi
    if [ -n "$interp_l" ]; then
      add_finding HIGH NET "解释器或网络工具进程直接监听端口" "$interp_l" "bash/python/perl/nc 等进程监听端口通常是反弹 Shell 或后门的典型特征；请立即保留现场并终止进程，排查启动方式。"
    fi
  fi

  # ---------- NET-02 已建立连接与外联 ----------
  local st2=""
  if ! have ss && ! have netstat; then st2="跳过：系统既无 ss 也无 netstat 命令"; fi
  chk "NET-02" "已建立网络连接与外联分析（公网连接 / 可疑进程外联）" 'ss -tanp state established   # 回退 netstat -antp' "$st2"
  capture "04_net_conn.txt" 15 'if command -v ss >/dev/null 2>&1; then ss -tanp state established 2>/dev/null; elif command -v netstat >/dev/null 2>&1; then netstat -antp 2>/dev/null | grep -E "ESTABLISHED|Proto"; else echo NO_TOOL; fi'
  if [ -z "$st2" ] && parse_conn; then
    local ext_c="" susp_c="" nex=0 nconn=0
    local cproto clocal cremote cproc chost cport cpid cexe
    while IFS=$'\t' read -r cproto clocal cremote cproc; do
      [ -n "$cremote" ] || continue
      nconn=$((nconn + 1))
      chost="${cremote%:*}"; cport="${cremote##*:}"
      is_private_ip "$chost" && continue
      nex=$((nex + 1))
      [ "$nex" -le 40 ] && ext_c="${ext_c}$(printf '%-24s %-22s → %-22s  进程=%s' "$clocal" "$cproto" "$cremote" "$cproc")"$'\n'
      cpid="${cproc##*/}"
      case "$cpid" in ''|*[!0-9]*) continue ;; esac
      cexe="$(readlink "/proc/$cpid/exe" 2>/dev/null)"
      case "$cexe" in
        /tmp/*|/var/tmp/*|/dev/shm/*|*' (deleted)')
          susp_c="${susp_c}$(printf '本机 %s → %s  进程=%s  EXE=%s' "$clocal" "$cremote" "$cproc" "$cexe")"$'\n' ;;
      esac
    done < "$WORK_DIR/conn.tsv"
    if [ "$nex" -gt 0 ]; then
      add_finding INFO NET "存在 ${nex} 条公网已建立连接（共 ${nconn} 条 ESTABLISHED）" "$ext_c" "核实所有外联 IP 是否为业务通信或已知运维来源；陌生 IP 可结合 whois/威胁情报研判，必要时在边界封禁并抓包留存。"
    fi
    if [ -n "$susp_c" ]; then
      add_finding HIGH NET "可疑进程（临时目录/已删除可执行文件）存在公网连接" "$susp_c" "高度疑似远控或数据外传；立即在边界封禁对端 IP、抓包留存，并终止对应进程、排查落地来源。"
    fi
  fi

  # ---------- NET-03 hosts/DNS/路由/混杂模式 ----------
  chk "NET-03" "hosts 文件、DNS、路由、IP 转发与网卡混杂模式检查" 'cat /etc/resolv.conf /etc/hosts; ip route; cat /proc/sys/net/ipv4/ip_forward; ip -o link'
  capture "04_net_config.txt" 10 'echo "---resolv.conf---"; cat /etc/resolv.conf 2>/dev/null; echo "---hosts---"; cat /etc/hosts 2>/dev/null; echo "---route---"; ip route 2>/dev/null || route -n 2>/dev/null; echo "---ip_forward---"; cat /proc/sys/net/ipv4/ip_forward 2>/dev/null; echo "---promisc---"; ip -o link 2>/dev/null | grep -i promisc || echo none; echo "---neigh---"; ip neigh 2>/dev/null | head -n 30'
  local custom_hosts
  custom_hosts="$(awk 'NF>=2 && $1 !~ /^#/ && $2 !~ /^(localhost|localhost\.localdomain|localhost4|localhost4\.localdomain|localhost6|localhost6\.localdomain|ip6-localhost|ip6-loopback|broadcasthost|ip6-allnodes|ip6-allrouters)$/ && $1 !~ /^127\./ && $1 !~ /^::1$/ {print}' /etc/hosts 2>/dev/null | head -n 30)"
  if [ -n "$custom_hosts" ]; then
    add_finding LOW NET "/etc/hosts 存在自定义主机解析条目" "$custom_hosts" "确认域名映射未被恶意劫持（如更新源、安全设备域名被指向内网）；非业务必要的映射建议清理。"
  fi
  if [ "$(cat /proc/sys/net/ipv4/ip_forward 2>/dev/null)" = "1" ]; then
    add_finding LOW NET "IP 转发（ip_forward）已开启" "net.ipv4.ip_forward = 1" "若主机未运行 Docker/K8s、VPN、软路由或负载均衡，IP 转发开启可能被用于流量转发/跳板；确认用途后关闭。"
  fi
  local promisc
  promisc="$(ip -o link 2>/dev/null | grep -i promisc | head -n 10)"
  if [ -n "$promisc" ]; then
    add_finding MEDIUM NET "网卡处于混杂模式（PROMISC）" "$promisc" "混杂模式通常用于抓包监听；确认是否为授权抓包/监控软件，否则可能是流量嗅探后门，建议关闭（ip link set dev <网卡> promisc off）。"
  fi

  # ---------- NET-04 防火墙与 NAT 规则 ----------
  local st4=""
  if [ "$IS_ROOT" -eq 0 ]; then st4="跳过：当前用户无权限读取防火墙规则（建议 root 执行）"; fi
  chk "NET-04" "防火墙运行状态与 iptables/nftables NAT、转发规则检查" 'systemctl is-active firewalld ufw; ufw status; iptables -S; iptables -t nat -S; nft list ruleset' "$st4"
  capture "04_net_fw.txt" 20 'echo "---firewalld---"; systemctl is-active firewalld 2>/dev/null; echo "---ufw---"; ufw status 2>/dev/null | head -n 20; echo "---iptables filter---"; iptables -S 2>/dev/null | head -n 150; echo "---iptables nat---"; iptables -t nat -S 2>/dev/null | head -n 100; echo "---nft---"; nft list ruleset 2>/dev/null | head -n 150'
  if [ -z "$st4" ]; then
    local nat_hits
    nat_hits="$(iptables -t nat -S 2>/dev/null | grep -E '\-j (DNAT|REDIRECT)' | grep -vE 'DOCKER|KUBE-' | head -n 20 || true)"
    if [ -n "$nat_hits" ]; then
      add_finding MEDIUM NET "iptables NAT 表存在端口转发/重定向规则" "$nat_hits" "端口转发常被用于内网穿透或持久化后门；确认转发规则由正规业务配置，否则删除并排查添加者。"
    fi
    local fw=none
    if systemctl is-active --quiet firewalld 2>/dev/null; then fw=firewalld; fi
    if ufw status 2>/dev/null | grep -qE '^Status: active'; then fw=ufw; fi
    local rule_n
    rule_n="$(iptables -S 2>/dev/null | grep -cE '^-A ' || echo 0)"
    if [ "$rule_n" -gt 0 ] 2>/dev/null; then fw=iptables; fi
    if [ "$fw" = "none" ] && [ "$IS_CONTAINER" -eq 0 ]; then
      add_finding LOW NET "未检测到有效的主机防火墙规则" "firewalld/ufw 未处于 active 状态，iptables filter 表无自定义规则。" "建议启用主机防火墙（firewalld/ufw/iptables）并仅放行必要业务端口与可信来源。"
    fi
  fi
}
# ============================== 模块 PER：持久化与自启动 ==============================
# 可疑执行特征（用于计划任务/启动脚本/服务单元/临时目录文件；全局复用）
SUSP_EXEC_RE='(curl|wget)[[:space:]][^|]*\|[[:space:]]*(/usr/bin/|/bin/)?(ba|z|da)?sh|base64[[:space:]]+(-d|--decode)|/dev/(tcp|udp)/|(nc|ncat|netcat)[[:space:]].*( -e |--exec)|python[0-9.]*[[:space:]]+-c[[:space:]].*(socket|urllib|urlopen|subprocess)|perl[[:space:]]+-e[[:space:]].*socket|socat[[:space:]].*(exec:|EXEC:)|bash[[:space:]]+-i|(^|[;&|[:space:]])(tftp|ftpget)[[:space:]]|/dev/shm/|LD_PRELOAD=|echo[[:space:]].*>>[[:space:]]*(/root/\.ssh/authorized_keys|/etc/rc\.local|/etc/ld\.so\.preload)|(^|[;&|[:space:]])(chmod[[:space:]]+([0-7]*[4-7][0-7]{3}|\+x|u\+s)[[:space:]]+/[^ ]*(tmp|dev/shm))'
SUSP_TAMPER_RE='alias[[:space:]]+(ls|ps|top|netstat|ss|lsof|last|lastlog|history|find|grep)=.*(\||;|&&|curl|wget|nc |/tmp/|/dev/shm|base64|python|perl|bash|sh -c)|HISTFILE=/dev/null|unset[[:space:]]+HISTFILE|HISTSIZE=0|export[[:space:]]+HISTFILE=/dev/null'

mod_per() {
  local SRE="$SUSP_EXEC_RE" TAMPER_RE="$SUSP_TAMPER_RE"

  # ---------- PER-01 crontab 计划任务 ----------
  chk "PER-01" "计划任务检查：用户 crontab、/etc/crontab、/etc/cron.d、/etc/cron.{hourly,daily,weekly,monthly}" 'cat /etc/crontab /etc/cron.d/* /var/spool/cron/*; crontab -l'
  capture "05_per_cron.txt" 20 'echo "---crontab -l (current user)---"; crontab -l 2>/dev/null | head -n 50; echo "---cron files---"; for f in /etc/crontab /etc/cron.d/* /etc/cron.hourly/* /etc/cron.daily/* /etc/cron.weekly/* /etc/cron.monthly/* /var/spool/cron/* /var/spool/cron/crontabs/*; do [ -f "$f" ] || continue; echo "=== $f  (mtime: $(stat -c %y "$f" 2>/dev/null | cut -d. -f1)) ==="; cut -c1-300 "$f" 2>/dev/null | head -n 40; done'
  local cron_recent="" cron_susp="" ncron=0 cf
  while IFS= read -r cf; do
    [ -f "$cf" ] || continue
    ncron=$((ncron + 1))
    if is_recent "$cf" "$WATCH_DAYS"; then
      cron_recent="${cron_recent}$(printf '%-55s 修改时间: %s' "$cf" "$(file_mtime "$cf")")"$'\n'
    fi
    local m
    m="$(grep -nEi "$SRE" "$cf" 2>/dev/null | grep -vE '^[0-9]+:[[:space:]]*#' | head -n 8)"
    if [ -n "$m" ]; then
      cron_susp="${cron_susp}${cron_susp:+
}[$cf]
$m"
    fi
  done < <(find /etc/crontab /etc/cron.d /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly /var/spool/cron -type f 2>/dev/null | sort -u)
  if [ -n "$cron_susp" ]; then
    add_finding HIGH PER "计划任务/定时脚本包含可疑下载执行特征" "$cron_susp" "立即核查对应计划任务与脚本内容并确认来源；非授权任务应删除，同时排查写入者及执行记录（cron 日志）。"
  fi
  if [ -n "$cron_recent" ]; then
    add_finding MEDIUM PER "计划任务文件在近 ${WATCH_DAYS} 天内被修改" "$cron_recent" "核实是否为正常运维新增/调整的定时任务；重点检查任务内容是否包含下载执行、反弹 Shell 或写入公钥等行为。"
  fi

  # ---------- PER-02 at 一次性任务 ----------
  chk "PER-02" "at 一次性计划任务检查" 'atq; ls -la /var/spool/cron/atjobs'
  capture "05_per_at.txt" 10 'echo "---atq---"; atq 2>/dev/null; echo "---atjob files---"; ls -la /var/spool/cron/atjobs /var/spool/at /var/spool/atjobs 2>/dev/null; echo "---content---"; for j in /var/spool/cron/atjobs/* /var/spool/at/* /var/spool/atjobs/*; do [ -f "$j" ] || continue; echo "== $j =="; tr -cd "\11\12\15\40-\176" < "$j" 2>/dev/null | tail -n 20; done | head -n 80'
  local atjobs atqout
  atqout="$(atq 2>/dev/null | head -n 20)"
  atjobs="$(find /var/spool/cron/atjobs /var/spool/at /var/spool/atjobs -type f 2>/dev/null | head -n 20)"
  if [ -n "$atqout" ] || [ -n "$atjobs" ]; then
    add_finding MEDIUM PER "发现 at 一次性计划任务" "${atqout:-(atq 无输出，但存在任务文件)}
${atjobs}" "确认该一次性任务是否由运维创建；攻击者常利用 at 任务在特定时间执行恶意脚本。可用 at -c <任务号> 查看完整内容。"
  fi

  # ---------- PER-03 systemd 服务单元/定时器 ----------
  local st3=""
  if [ ! -d /etc/systemd/system ] && [ ! -d /usr/lib/systemd/system ] && [ ! -d /lib/systemd/system ] && ! have systemctl; then
    st3="跳过：未检测到 systemd 环境"
  fi
  chk "PER-03" "systemd 服务单元与定时器检查（可疑 ExecStart、非标准路径、近期修改）" 'systemctl list-units --type=service --state=running; find /etc/systemd/system -name "*.service" -mtime -N; grep -rn "ExecStart=" /etc/systemd/system /usr/lib/systemd/system ...' "$st3"
  capture "05_per_systemd.txt" 30 'echo "---running services---"; systemctl list-units --type=service --state=running --no-pager --no-legend 2>/dev/null | head -n 120; echo "---timers---"; systemctl list-timers --all --no-pager --no-legend 2>/dev/null | head -n 60; echo "---recent unit files(/etc/systemd/system)---"; find /etc/systemd/system /run/systemd/system /etc/systemd/user -type f \( -name "*.service" -o -name "*.timer" -o -name "*.socket" \) -mtime -'"$WATCH_DAYS"' 2>/dev/null | head -n 60; echo "---suspicious ExecStart---"; grep -rnE "^[[:space:]]*Exec[A-Za-z]*=" /etc/systemd/system /usr/lib/systemd/system /lib/systemd/system /run/systemd/system /etc/systemd/user 2>/dev/null | grep -Ei "(/tmp/|/var/tmp/|/dev/shm/)|(curl|wget)[[:space:]]|bash[[:space:]]+-c|base64|nc[[:space:]]+-e|python[0-9.]*[[:space:]]+-c" | grep -vE ":[0-9]+:[[:space:]]*#" | head -n 30; echo "---non-standard path ExecStart---"; grep -rnE "^[[:space:]]*ExecStart=" /etc/systemd/system /run/systemd/system 2>/dev/null | grep -E "(/root/|/home/|/var/www/|/tmp/|/var/tmp/|/dev/shm/)" | grep -vE ":[0-9]+:[[:space:]]*#" | head -n 30'
  if [ -z "$st3" ]; then
    local sd_susp="" sd_recent="" sd_path=""
    sd_susp="$(grep -rnE '^[[:space:]]*Exec[A-Za-z]*=' /etc/systemd/system /usr/lib/systemd/system /lib/systemd/system /run/systemd/system /etc/systemd/user 2>/dev/null | grep -Ei '(/tmp/|/var/tmp/|/dev/shm/)|(curl|wget)[[:space:]]|bash[[:space:]]+-c|base64|nc[[:space:]]+-e|python[0-9.]*[[:space:]]+-c' | grep -vE ':[0-9]+:[[:space:]]*#' | head -n 20)"
    sd_recent="$(find /etc/systemd/system /run/systemd/system /etc/systemd/user /usr/lib/systemd/system /lib/systemd/system -type f \( -name '*.service' -o -name '*.timer' -o -name '*.socket' \) -mtime -"$WATCH_DAYS" 2>/dev/null | head -n 40)"
    sd_path="$(grep -rnE '^[[:space:]]*ExecStart=' /etc/systemd/system /run/systemd/system /etc/systemd/user 2>/dev/null | grep -E '(/root/|/home/|/var/www/|/tmp/|/var/tmp/|/dev/shm/)' | grep -vE ':[0-9]+:[[:space:]]*#' | head -n 20)"
    if [ -n "$sd_susp" ]; then
      add_finding HIGH PER "systemd 服务 ExecStart 包含可疑下载执行/临时目录命令" "$sd_susp" "立即核查对应服务单元来源与启用时间（systemctl cat <unit>；systemctl list-unit-files | grep enabled）；非授权服务应停止、禁用并删除。"
    fi
    if [ -n "$sd_path" ]; then
      add_finding MEDIUM PER "systemd 服务 ExecStart 指向非标准路径（/root、/home、/var/www 等）" "$sd_path" "核实该服务是否为正规业务自建服务；否则检查对应可执行文件与服务的创建时间，判断是否被植入持久化后门。"
    fi
    if [ -n "$sd_recent" ]; then
      add_finding MEDIUM PER "systemd 单元文件在近 ${WATCH_DAYS} 天内被修改" "$sd_recent" "核实是否为正常软件安装或运维变更；重点检查新增单元是否设置了开机自启（systemctl is-enabled <unit>）。"
    fi
    # 用户级 systemd 单元
    local f home udir
    for home in /root /home/*; do
      [ -d "$home/.config/systemd/user" ] || continue
      udir="$(find "$home/.config/systemd/user" -type f -name '*.service' 2>/dev/null | head -n 20)"
      if [ -n "$udir" ]; then
        add_finding MEDIUM PER "发现用户级 systemd 服务单元" "$home/.config/systemd/user/
$udir" "用户级 unit 无需 root 即可常驻，常被攻击者用于持久化；请检查内容并确认是否为本人配置（systemctl --user list-units）。"
      fi
    done
  fi

  # ---------- PER-04 rc.local / init 脚本 ----------
  chk "PER-04" "启动脚本检查：/etc/rc.local、/etc/init.d 近期修改与可疑命令" 'for f in /etc/rc.local /etc/rc.d/rc.local /etc/init.d/*; do stat $f; grep -Ei "curl|wget|base64|/dev/tcp|nc -e|bash -i" $f; done'
  capture "05_per_init.txt" 15 'for f in /etc/rc.local /etc/rc.d/rc.local /etc/init.d/* /etc/init/*.conf; do [ -f "$f" ] || continue; echo "=== $f  (mtime: $(stat -c %y "$f" 2>/dev/null | cut -d. -f1)) ==="; cut -c1-300 "$f" 2>/dev/null | head -n 30; done | head -n 150'
  local init_susp="" init_recent="" f
  while IFS= read -r f; do
    [ -f "$f" ] || continue
    is_recent "$f" "$WATCH_DAYS" && init_recent="${init_recent}$(printf '%-45s 修改时间: %s' "$f" "$(file_mtime "$f")")"$'\n'
    local m
    m="$(grep -nEi "$SRE" "$f" 2>/dev/null | grep -vE '^[0-9]+:[[:space:]]*#' | head -n 6)"
    [ -n "$m" ] && init_susp="${init_susp}${init_susp:+
}[$f]
$m"
  done < <(ls /etc/rc.local /etc/rc.d/rc.local /etc/init.d/* /etc/init/*.conf 2>/dev/null)
  if [ -n "$init_susp" ]; then
    add_finding HIGH PER "启动脚本（rc.local / init.d）包含可疑下载执行特征" "$init_susp" "立即核查对应脚本内容，非授权内容应删除并追究写入来源；同时检查服务的自启动链接（/etc/rc*.d/）。"
  fi
  if [ -n "$init_recent" ]; then
    add_finding MEDIUM PER "启动脚本在近 ${WATCH_DAYS} 天内被修改" "$init_recent" "核实是否为正常配置变更；重点确认脚本中是否被追加了后门命令。"
  fi

  # ---------- PER-05 Shell 启动脚本与用户 rc 文件 ----------
  chk "PER-05" "Shell 启动脚本检查：/etc/profile、/etc/bashrc、profile.d、用户 ~/.bashrc 等" 'grep -nEi "<可疑特征>" /etc/profile /etc/bashrc /etc/profile.d/*.sh /root/.bashrc /home/*/.bashrc'
  capture "05_per_profile.txt" 15 'for f in /etc/profile /etc/bashrc /etc/bash.bashrc /etc/profile.d/*.sh /etc/zsh/zshrc /etc/zshrc /etc/environment /etc/zprofile; do [ -f "$f" ] || continue; echo "=== $f  (mtime: $(stat -c %y "$f" 2>/dev/null | cut -d. -f1)) ==="; cut -c1-300 "$f" 2>/dev/null | head -n 25; done | head -n 150'
  local pf_susp="" pf_recent="" pf_tamper="" pf_list=()
  for f in /etc/profile /etc/bashrc /etc/bash.bashrc /etc/zsh/zshrc /etc/zshrc /etc/environment /etc/zprofile; do
    [ -f "$f" ] && pf_list+=("$f")
  done
  while IFS= read -r f; do [ -f "$f" ] && pf_list+=("$f"); done < <(ls /etc/profile.d/*.sh 2>/dev/null)
  local u home uf
  while IFS=: read -r u home; do
    [ -d "$home" ] || continue
    for uf in .bashrc .bash_profile .bash_login .profile .zshrc .bash_logout .zshenv; do
      [ -f "$home/$uf" ] && pf_list+=("$home/$uf")
    done
  done < <(awk -F: '$6 ~ /^\// {print $1":"$6}' /etc/passwd 2>/dev/null | sort -u -t: -k2,2)
  for f in "${pf_list[@]}"; do
    [ -f "$f" ] || continue
    is_recent "$f" "$WATCH_DAYS" && pf_recent="${pf_recent}$(printf '%-45s 修改时间: %s' "$f" "$(file_mtime "$f")")"$'\n'
    local m
    m="$(grep -nEi "$SRE" "$f" 2>/dev/null | grep -vE '^[0-9]+:[[:space:]]*#' | head -n 5)"
    [ -n "$m" ] && pf_susp="${pf_susp}${pf_susp:+
}[$f]
$m"
    m="$(grep -nEi "$TAMPER_RE" "$f" 2>/dev/null | grep -vE '^[0-9]+:[[:space:]]*#' | head -n 5)"
    [ -n "$m" ] && pf_tamper="${pf_tamper}${pf_tamper:+
}[$f]
$m"
  done
  if [ -n "$pf_susp" ]; then
    add_finding HIGH PER "Shell 启动脚本包含可疑下载执行/反弹 Shell/预加载特征" "$pf_susp" "此类文件会在用户登录时自动执行，是常见的持久化位置；请立即还原被篡改内容，并排查登录来源与后续操作。"
  fi
  if [ -n "$pf_tamper" ]; then
    add_finding MEDIUM PER "Shell 启动脚本存在命令别名篡改或历史记录禁用痕迹" "$pf_tamper" "篡改 ls/ps/ss 等别名或禁用 HISTFILE 常用于隐藏行踪；请核实并恢复默认配置。"
  fi
  if [ -n "$pf_recent" ]; then
    add_finding MEDIUM PER "Shell 启动脚本在近 ${WATCH_DAYS} 天内被修改" "$pf_recent" "核实是否为正常环境变量调整；若为用户目录下的 rc 文件被修改，请重点确认是否被植入后门。"
  fi

  # ---------- PER-06 udev 规则 ----------
  local st6=""
  if [ ! -d /etc/udev/rules.d ] && [ ! -d /lib/udev/rules.d ] && [ ! -d /usr/lib/udev/rules.d ]; then
    st6="跳过：未检测到 udev 规则目录"
  fi
  chk "PER-06" "udev 规则持久化检查（RUN 执行动作 / 近期修改）" 'grep -rnE "RUN.*(curl|wget|/tmp/|/dev/shm|sh -c)" /etc/udev/rules.d /lib/udev/rules.d /usr/lib/udev/rules.d'
  capture "05_per_udev.txt" 15 'echo "---suspicious udev RUN---"; grep -rnE "RUN[[:alnum:]_]*[[:space:]]*\+?=" /etc/udev/rules.d /lib/udev/rules.d /usr/lib/udev/rules.d 2>/dev/null | grep -Ei "(curl|wget|/tmp/|/var/tmp/|/dev/shm/|sh[[:space:]]+-c|bash|python|nc[[:space:]])" | grep -vE ":[0-9]+:[[:space:]]*#" | head -n 30; echo "---recent rules in /etc/udev/rules.d---"; find /etc/udev/rules.d -type f -mtime -'"$WATCH_DAYS"' 2>/dev/null | head -n 30'
  if [ -z "$st6" ]; then
    local udev_hit udev_rec
    udev_hit="$(grep -rnE 'RUN[[:alnum:]_]*[[:space:]]*\+?=' /etc/udev/rules.d /lib/udev/rules.d /usr/lib/udev/rules.d 2>/dev/null | grep -Ei '(curl|wget|/tmp/|/var/tmp/|/dev/shm/|sh[[:space:]]+-c|bash|python|nc[[:space:]])' | grep -vE ':[0-9]+:[[:space:]]*#' | head -n 20)"
    udev_rec="$(find /etc/udev/rules.d -type f -mtime -"$WATCH_DAYS" 2>/dev/null | head -n 20)"
    if [ -n "$udev_hit" ]; then
      add_finding MEDIUM PER "udev 规则包含可疑执行动作（RUN=）" "$udev_hit" "udev 规则可在设备事件触发时以 root 执行命令，属于隐蔽持久化方式；请核实规则来源，非授权规则立即删除。"
    fi
    if [ -n "$udev_rec" ]; then
      add_finding LOW PER "udev 自定义规则在近 ${WATCH_DAYS} 天内被修改" "$udev_rec" "确认规则是否为正常外设/存储配置；异常时检查规则内容是否包含 RUN 执行动作。"
    fi
  fi
}
# ============================== 模块 FILE：文件系统与 Webshell ==============================
# 常见 SUID/SGID 基线程序名
G_SUID_BASELINE='^(su|sudo|passwd|ssh-agent|utempter|pam_extrausers_chkpwd|chsh|chfn|newgrp|gpasswd|sg|chage|expiry|mount|umount|mount\.nfs|mount\.cifs|umount\.nfs|umount\.cifs|ping|ping6|fping|pkexec|polkit-agent-helper-1|dbus-daemon-launch-helper|fusermount|fusermount3|ntfs-3g|vmware-user-suid-wrapper|ssh-keysign|at|crontab|wall|write|bsd-write|unix_chkpwd|pam_timestamp_check|postdrop|postqueue|sendmail|suexec|staprun|Xorg|Xorg\.wrap|snap-confine|chrome-sandbox|nvidia-modprobe|newuidmap|newgidmap|traceroute|traceroute6|mtr-packet|ppp|procmail|lockdev|xlock|gst-plugin-scanner|gnome-keyring-daemon|ksu|bwrap|flatpak|fish|udisksctl|umount\.udisks2|nmap|nmap-unprivileged)$'

# Webshell 高危内容特征（PHP / JSP / ASP）
read -r -d '' WS_HIGH_RE <<'WSRE' || true
eval[[:space:]]*\([[:space:]]*\$_(POST|GET|REQUEST|COOKIE|SERVER|SESSION)|assert[[:space:]]*\([[:space:]]*\$_(POST|GET|REQUEST|COOKIE)|(system|exec|shell_exec|passthru|popen|proc_open)[[:space:]]*\([[:space:]]*\$_(POST|GET|REQUEST|COOKIE)|eval[[:space:]]*\([[:space:]]*(base64_decode|gzinflate|gzuncompress|str_rot13|stripslashes|rawurldecode)|preg_replace[[:space:]]*\([[:space:]]*["'][^"']*/[a-zA-Z]*e[a-zA-Z]*["']|create_function[[:space:]]*\(.*eval|file_put_contents[[:space:]]*\([[:space:]]*[^,]*\$_(POST|GET|REQUEST|COOKIE)|move_uploaded_file[[:space:]]*\([^)]*\$_(POST|GET|REQUEST|FILES)|\$_POST\[[^]]*\][[:space:]]*\(|e45e329feb5d925b|function[[:space:]]+encode[[:space:]]*\([[:space:]]*\$D[[:space:]]*,[[:space:]]*\$K|gzinflate[[:space:]]*\([[:space:]]*base64_decode|Runtime\.getRuntime\(\)\.exec\([[:space:]]*(request\.getParameter|new String)|ProcessBuilder[^;]*request\.getParameter|eval[[:space:]]*\([[:space:]]*(request|Request)[.(]|execute[[:space:]]*\([[:space:]]*(request|Request)[.(]
WSRE
# Webshell 需人工确认特征
read -r -d '' WS_MED_RE <<'WSRE' || true
eval[[:space:]]*\([[:space:]]*\$|assert[[:space:]]*\(|create_function[[:space:]]*\(|base64_decode[[:space:]]*\([[:space:]]*["'][A-Za-z0-9+/=]{60,}|getRuntime\(\)\.exec|ProcessBuilder|ScriptEngineManager|shell_exec[[:space:]]*\(|passthru[[:space:]]*\(|(system|exec)[[:space:]]*\([[:space:]]*\$
WSRE

# 自动发现 Web 根目录（结果放入全局数组 WEBROOTS）
WEBROOTS=()
add_webroot() {
  local d="$1" e
  [ -n "$d" ] || return 0
  [ -d "$d" ] || return 0
  for e in "${WEBROOTS[@]}"; do [ "$e" = "$d" ] && return 0; done
  WEBROOTS+=("$d")
}
discover_webroots() {
  local d cfg
  for d in "${USER_WEBROOTS[@]}"; do add_webroot "$d"; done
  # nginx: root / alias 指令
  for cfg in /etc/nginx/nginx.conf /etc/nginx/conf.d/*.conf /etc/nginx/sites-enabled/* /usr/local/nginx/conf/nginx.conf /usr/local/openresty/nginx/conf/nginx.conf /opt/nginx/conf/nginx.conf; do
    [ -f "$cfg" ] || continue
    while IFS= read -r d; do add_webroot "$d"; done < <(grep -hoE '^[[:space:]]*(root|alias)[[:space:]]+[^;]+' "$cfg" 2>/dev/null | awk '{print $2}' | tr -d '";' | grep -v '\$' | head -n 5)
  done
  # apache: DocumentRoot
  for cfg in /etc/httpd/conf/httpd.conf /etc/httpd/conf.d/*.conf /etc/apache2/apache2.conf /etc/apache2/sites-enabled/* /etc/apache2/sites-available/*; do
    [ -f "$cfg" ] || continue
    while IFS= read -r d; do add_webroot "$d"; done < <(grep -hiE '^[[:space:]]*DocumentRoot[[:space:]]+' "$cfg" 2>/dev/null | awk '{print $2}' | tr -d '"\047' | grep -v '\$' | head -n 5)
  done
  # 常见默认及自定义 Web 目录
  for d in /var/www /var/www/html /usr/share/nginx/html /usr/share/nginx /usr/local/nginx/html /usr/local/apache2/htdocs /www/wwwroot /data/www /data/wwwroot /data/web /data/webroot /opt/www /opt/web /home/wwwroot /srv/www /var/lib/tomcat*/webapps /opt/tomcat*/webapps /usr/local/tomcat*/webapps /usr/local/tomcat /opt/apache-tomcat*/webapps; do
    [ -d "$d" ] && add_webroot "$d"
  done
  # 限制数量，避免误扫过大的非 Web 目录
  if [ "${#WEBROOTS[@]}" -gt 15 ]; then WEBROOTS=("${WEBROOTS[@]:0:15}"); fi
  return 0
}

# Webshell 内容扫描: scan_ws <root> <pattern> <timeout>
scan_ws() {
  local root="$1" pat="$2" tmo="$3"
  if [ "$MODE" = "quick" ]; then
    timeout "$tmo" bash -c 'find "$1" -xdev -type f \( -name "*.php" -o -name "*.phtml" -o -name "*.php5" -o -name "*.jsp" -o -name "*.jspx" -o -name "*.asp" -o -name "*.aspx" -o -name "*.ashx" -o -name "*.asmx" -o -name "*.cer" -o -name "*.cgi" \) -mtime -"$3" -print0 2>/dev/null | xargs -0 -r grep -lEi -- "$2" 2>/dev/null | head -n 60' _ "$root" "$pat" "$WATCH_DAYS" 2>/dev/null
  else
    timeout "$tmo" grep -rIlEi \
      --include='*.php' --include='*.phtml' --include='*.php5' --include='*.php7' \
      --include='*.jsp' --include='*.jspx' --include='*.asp' --include='*.aspx' \
      --include='*.ashx' --include='*.asmx' --include='*.cer' --include='*.ck' --include='*.cgi' \
      --exclude-dir=node_modules --exclude-dir=.git \
      -- "$pat" "$root" 2>/dev/null | head -n 60
  fi
}

mod_file() {
  # ---------- FILE-01 关键目录近期变更文件 ----------
  local st1=""
  [ "$MODE" = "quick" ] && st1="跳过：quick 模式不执行近期变更文件扫描"
  chk "FILE-01" "关键目录近期变更文件扫描（系统二进制目录、/etc、/opt、/srv 等）" "find /bin /sbin /usr/bin /usr/sbin /usr/local/bin /usr/local/sbin /usr/lib /etc /opt /srv -xdev -type f -mtime -$WATCH_DAYS" "$st1"
  capture "06_file_recent.txt" 45 'find /bin /sbin /usr/bin /usr/sbin /usr/local/bin /usr/local/sbin /usr/local/lib /usr/lib /usr/lib64 /etc /opt /srv /tmp /var/tmp /dev/shm -xdev -type f -mtime -'"$WATCH_DAYS"' -printf "%TY-%Tm-%Td %TH:%TM  %u  %6s  %p\n" 2>/dev/null | sort -r | head -n 400'
  if [ -z "$st1" ]; then
    local body sys_hits etc_hits sys_n etc_n
    body="$(raw_body 06_file_recent.txt)"
    sys_hits="$(printf '%s\n' "$body" | awk '$NF ~ /^\/(usr\/)?(local\/)?(s?bin|lib|lib64)\// {print}' | head -n 40)"
    etc_hits="$(printf '%s\n' "$body" | awk '$NF ~ /^\/etc\// {print}' | head -n 40)"
    sys_n="$(printf '%s\n' "$sys_hits" | grep -c . || true)"
    etc_n="$(printf '%s\n' "$etc_hits" | grep -c . || true)"
    if [ "${sys_n:-0}" -gt 0 ]; then
      add_finding MEDIUM FILE "系统可执行/库目录近 ${WATCH_DAYS} 天存在 ${sys_n} 个变更文件（含新增/修改）" "$sys_hits" "核实这些文件是否由正规软件升级/安装产生（rpm -qf <文件> / dpkg -S <文件> 查看归属，rpm -Vf / debsums 校验）；对无法归属或来源不明的文件重点排查。"
    fi
    if [ "${etc_n:-0}" -gt 0 ]; then
      add_finding LOW FILE "/etc 配置目录近 ${WATCH_DAYS} 天存在 ${etc_n} 个变更文件" "$etc_hits" "配置文件变更可能来自正常运维或软件升级，请结合变更单核实；重点关注账号、SSH、计划任务、服务配置相关文件。"
    fi
  fi

  # ---------- FILE-02 系统关键文件完整性校验 ----------
  local st2="" tmo2=120 integ_tool=""
  if [ "$MODE" = "quick" ]; then st2="跳过：quick 模式不执行完整性校验"; fi
  if have rpm; then integ_tool=rpm; elif have dpkg; then integ_tool=dpkg; else integ_tool=""; fi
  if [ -z "$st2" ] && [ -z "$integ_tool" ]; then st2="跳过：未检测到 rpm 或 dpkg 包管理工具"; fi
  [ "$MODE" = "full" ] && tmo2=240
  chk "FILE-02" "系统关键文件完整性校验（rpm -Va 摘要不一致 / dpkg -V）" 'rpm -Va --nomtime --noscripts | grep -E "^..5"; dpkg -V' "$st2"
  capture "06_file_integrity.txt" "$tmo2" 'if command -v rpm >/dev/null 2>&1; then echo "---rpm -Va (digest mismatch)---"; rpm -Va --nomtime --noscripts 2>/dev/null | grep -E "^..5" | head -n 200; elif command -v dpkg >/dev/null 2>&1; then echo "---dpkg -V---"; dpkg -V 2>/dev/null | head -n 200; else echo NO_TOOL; fi'
  if [ -z "$st2" ]; then
    if [ "$LAST_RC" -eq 124 ]; then
      add_finding INFO FILE "系统文件完整性校验超时未完成" "完整性校验（${integ_tool}）执行超过 ${tmo2} 秒被终止，建议在业务低峰期使用 full 模式或手工执行校验命令。" "可手工执行：rpm -Va --nomtime --noscripts | grep -E '^..5'  或  dpkg -V  进行核查。"
    else
      local raw_il hi_l mid_l line path
      hi_l=""; mid_l=""
      while IFS= read -r line; do
        case "$line" in ---*|NO_TOOL*|'') continue ;; esac
        path="$(printf '%s' "$line" | awk '{print $NF}')"
        case "$path" in
          /etc/*|/var/*|/usr/share/doc/*|/usr/share/man/*|/usr/share/info/*|/usr/share/locale/*) continue ;;
        esac
        case "$line" in
          *' c '*) continue ;;
        esac
        case "$path" in
          /bin/*|/sbin/*|/usr/bin/*|/usr/sbin/*|/usr/lib/*|/usr/lib64/*|/lib/*|/lib64/*|/usr/local/*)
            hi_l="${hi_l}${hi_l:+
}${line}" ;;
          *)
            mid_l="${mid_l}${mid_l:+
}${line}" ;;
        esac
      done < <(raw_body 06_file_integrity.txt | head -n 200)
      if [ -n "$hi_l" ]; then
        add_finding HIGH FILE "系统二进制/库文件与软件包记录不一致（摘要校验失败）" "$hi_l" "系统可执行文件或动态库被修改是典型的木马/后门植入迹象；请立即备份样本并比对官方软件包（rpm -qf / dpkg -S 查看归属后重新安装或离线比对哈希），同时排查修改时间与来源。"
      fi
      if [ -n "$mid_l" ]; then
        add_finding MEDIUM FILE "软件包校验发现其他文件摘要不一致" "$mid_l" "结合文件路径与修改时间确认为正常配置调整还是被篡改；来源不明文件请提取样本进一步分析。"
      fi
    fi
  fi

  # ---------- FILE-03 临时目录可执行文件/ELF/可疑脚本 ----------
  chk "FILE-03" "临时目录（/tmp、/var/tmp、/dev/shm）可执行文件、ELF 样本与可疑脚本检查" 'find /tmp /var/tmp /dev/shm -type f -ls; 对 ELF 文件头 7f454c46 判定; grep -Ei "<可疑执行特征>" /tmp/*'
  capture "06_file_tmp.txt" 25 'find /tmp /var/tmp /dev/shm -xdev \( -type f -o -type l \) -printf "%M %u %6s  %TY-%Tm-%Td %TH:%TM  %p -> %l\n" 2>/dev/null | head -n 300'
  local elf_l="" exec_l="" tsusp_l="" ntmp=0 tf magic sz mm
  while IFS= read -r tf; do
    [ -f "$tf" ] || continue
    case "$tf" in "$RESULT_DIR"*|"$WORK_DIR"*) continue ;; esac
    case "$tf" in /tmp/bluehunt_*) continue ;; esac
    ntmp=$((ntmp + 1))
    magic="$(od -An -tx1 -N4 "$tf" 2>/dev/null | tr -d ' \n')"
    if [ "$magic" = "7f454c46" ]; then
      elf_l="${elf_l}${elf_l:+
}$(ls -ld "$tf" 2>/dev/null | awk '{print $1, $3, $5}')  $tf"
    elif [ -x "$tf" ]; then
      exec_l="${exec_l}${exec_l:+
}$(ls -ld "$tf" 2>/dev/null | awk '{print $1, $3, $5}')  $tf"
    fi
    sz="$(file_size "$tf")"
    if [ "${sz:-0}" -lt 1048576 ] 2>/dev/null && [ "$magic" != "7f454c46" ]; then
      mm="$(grep -nIEi "$SUSP_EXEC_RE" "$tf" 2>/dev/null | grep -vE '^[0-9]+:[[:space:]]*#' | head -n 3 | cut -c1-220)"
      [ -n "$mm" ] && tsusp_l="${tsusp_l}${tsusp_l:+
}[$tf]
$mm"
    fi
  done < <(find /tmp /var/tmp /dev/shm -xdev -type f 2>/dev/null | head -n 2000)
  if [ -n "$elf_l" ]; then
    add_finding HIGH FILE "临时目录发现 ELF 可执行文件（疑似恶意样本落地）" "$elf_l" "正常系统不会在 /tmp、/var/tmp、/dev/shm 存放 ELF 程序；请立即计算哈希并提取样本（cp 后 chmod 000 隔离），结合创建时间排查写入进程与来源。"
  fi
  if [ -n "$tsusp_l" ]; then
    add_finding HIGH FILE "临时目录中的脚本/文件内容命中可疑命令特征" "$tsusp_l" "疑似攻击落地脚本（下载执行、反弹 Shell、写入公钥等）；请提取样本并排查执行记录与网络连接。"
  fi
  if [ -n "$exec_l" ]; then
    add_finding MEDIUM FILE "临时目录存在具有可执行权限的文件" "$exec_l" "确认这些文件是否为运维临时脚本；非本人文件建议提取样本后清理，并检查是否被加入计划任务或自启动。" 
  fi

  # ---------- FILE-04 SUID/SGID 检查 ----------
  local st4="" tmo4=60
  [ "$MODE" = "quick" ] && st4="跳过：quick 模式不执行 SUID/SGID 扫描"
  [ "$MODE" = "full" ] && tmo4=120
  chk "FILE-04" "SUID/SGID 文件检查（非常规位置、shell/工具副本、近期变更、非基线程序）" 'find / -xdev -type f \( -perm -4000 -o -perm -2000 \) -printf "%m\t%u\t%T@\t%p\n"' "$st4"
  capture "06_file_suid.txt" "$tmo4" 'find / -xdev \( -path /proc -o -path /sys -o -path /dev -o -path /run -o -path /var/lib -o -path /var/cache -o -path /snap \) -prune -o -type f \( -perm -4000 -o -perm -2000 \) -printf "%m\t%u\t%T@\t%p\n" 2>/dev/null; for d in /home /opt /srv /tmp /var/tmp /usr/local /data /www; do [ -d "$d" ] && find "$d" -xdev -type f \( -perm -4000 -o -perm -2000 \) -printf "%m\t%u\t%T@\t%p\n" 2>/dev/null; done | head -n 400'
  if [ -z "$st4" ]; then
    local mode user epoch path base now suid_all="" suid_hi="" suid_recent="" suid_unknown="" nsuid=0 ishigh
    now="$(date +%s)"
    while IFS=$'\t' read -r mode user epoch path; do
      [ -n "$path" ] || continue
      case "$mode" in [0-9]*) ;; *) continue ;; esac
      nsuid=$((nsuid + 1))
      base="${path##*/}"
      ishigh=0
      suid_all="${suid_all}$(printf '%-5s %-10s %s' "$mode" "$user" "$path")"$'\n'
      case "$path" in
        /tmp/*|/var/tmp/*|/dev/shm/*|/home/*|/var/www/*|/srv/*)
          ishigh=1; suid_hi="${suid_hi}${suid_hi:+
}$(printf '%-5s %-8s %s' "$mode" "$user" "$path")" ;;
      esac
      case "$base" in
        bash|sh|dash|ksh|zsh|busybox|python|python2|python3|perl|php|nc|ncat|vim|vi|find|more|less|tail|cat|cp|tar|awk|sed|env|nohup|tee|dd)
          ishigh=1; suid_hi="${suid_hi}${suid_hi:+
}$(printf '%-5s %-8s %s' "$mode" "$user" "$path")" ;;
      esac
      epoch="${epoch%%.*}"
      if [ -n "$epoch" ] && [ $(( now - epoch )) -lt $(( WATCH_DAYS * 86400 )) ] 2>/dev/null; then
        suid_recent="${suid_recent}$(printf '%-5s %-8s 修改时间: %s  %s' "$mode" "$user" "$(date -d "@$epoch" '+%F %T' 2>/dev/null)" "$path")"$'\n'
      fi
      case "$mode" in
        [4567]*)
          if [ "$ishigh" -eq 0 ]; then
            printf '%s' "$base" | grep -qE "$G_SUID_BASELINE" || suid_unknown="${suid_unknown}$(printf '%-5s %-8s %s' "$mode" "$user" "$path")"$'\n'
          fi ;;
      esac
    done < <(raw_body 06_file_suid.txt | head -n 300)
    if [ -n "$suid_hi" ]; then
      add_finding HIGH FILE "发现高危 SUID/SGID 文件（位于可写/临时目录，或为 shell/常见工具副本）" "$suid_hi" "SUID 提权后门典型特征；请立即备份样本、检查属主与修改时间（stat），在确认影响前谨慎移除 SUID 位（chmod u-s / g-s）并排查植入来源。"
    fi
    if [ -n "$suid_recent" ]; then
      add_finding MEDIUM FILE "SUID/SGID 文件在近 ${WATCH_DAYS} 天内被修改" "$suid_recent" "核实是否为合法的软件升级；若非升级所致，重点检查该文件是否为后门或被篡改的提权程序。"
    fi
    if [ -n "$suid_unknown" ]; then
      add_finding LOW FILE "存在不在常见基线内的 SUID/SGID 文件，请人工确认" "$suid_unknown" "对照软件包归属（rpm -qf <文件> / dpkg -S <文件>）确认是否合法；来源不明的 SUID 程序应重点分析。"
    fi
    if [ "$nsuid" -gt 0 ]; then
      add_finding INFO FILE "SUID/SGID 文件清单（共 ${nsuid} 个）" "$(printf '%s' "$suid_all" | head -n 45)" "请知悉主机上所有 SUID/SGID 程序；非业务必要的 SUID 位建议移除（chmod u-s / g-s）。"
    fi
  fi

  # ---------- FILE-05 关键文件权限、/etc 可写文件、无属主文件 ----------
  chk "FILE-05" "关键文件权限、/etc 及其他用户可写文件、无属主文件检查" 'ls -ld /etc /etc/passwd /etc/shadow /etc/sudoers ...; find /etc -type f -perm -0002; find /tmp /var/www /home -nouser -o -nogroup'
  capture "06_file_perm.txt" 20 'echo "---critical perms---"; ls -ld /etc /etc/passwd /etc/shadow /etc/group /etc/sudoers /etc/ssh/sshd_config /etc/crontab /root 2>/dev/null; echo "---world-writable in /etc---"; find /etc -xdev -type f -perm -0002 2>/dev/null | head -n 30; echo "---world-writable in web dirs---"; find /var/www /usr/share/nginx /www/wwwroot /data/www /home /opt /srv -xdev -type f -perm -0002 2>/dev/null | head -n 30; echo "---nouser/nogroup---"; find /tmp /var/tmp /dev/shm /var/www /home /opt /srv -xdev \( -nouser -o -nogroup \) 2>/dev/null | head -n 30'
  local crit_ww etc_ww web_ww noowner etc_dir_ww etc_mode etc_o etc_g
  crit_ww="$(find /etc /etc/passwd /etc/shadow /etc/group /etc/gshadow /etc/sudoers /etc/ssh/sshd_config /etc/crontab -maxdepth 0 -perm /022 2>/dev/null | grep -v '^/etc$')"
  etc_dir_ww=""
  etc_mode="$(stat -c '%a' /etc 2>/dev/null)"
  if [ -n "$etc_mode" ]; then
    etc_o=$(( 10#$etc_mode % 10 )); etc_g=$(( (10#$etc_mode / 10) % 10 ))
    if [ $(( etc_o & 2 )) -ne 0 ] || [ $(( etc_g & 2 )) -ne 0 ]; then etc_dir_ww="/etc 目录权限=($etc_mode)"; fi
  fi
  etc_ww="$(find /etc -xdev -type f -perm -0002 2>/dev/null | head -n 30)"
  web_ww="$(find /var/www /usr/share/nginx /www/wwwroot /data/www /home /opt /srv -xdev -type f -perm -0002 2>/dev/null | head -n 30)"
  noowner="$(find /tmp /var/tmp /dev/shm /var/www /home /opt /srv -xdev \( -nouser -o -nogroup \) 2>/dev/null | head -n 30)"
  if [ -n "$crit_ww" ] || [ -n "$etc_ww" ] || [ -n "$etc_dir_ww" ]; then
    add_finding HIGH FILE "关键系统文件/目录权限过宽（组或其他用户可写）" "关键文件：${crit_ww:-无}
/etc 目录：${etc_dir_ww:-无}
/etc 下其他用户可写文件：
${etc_ww:-无}" "立即收紧权限（chmod o-w / chmod go-w），检查文件是否已被篡改（rpm -Vf / dpkg -V 或比对备份），非 root 可写系统配置是典型的本地提权途径。"
  fi
  if [ -n "$web_ww" ]; then
    add_finding MEDIUM FILE "Web/业务目录存在其他用户可写文件，请确认" "$web_ww" "Web 目录或业务目录可被任意用户写入，可能被 Web 服务账号利用植入 Webshell；建议收紧为最小权限。"
  fi
  if [ -n "$noowner" ]; then
    add_finding MEDIUM FILE "发现无属主或无属组的文件" "$noowner" "无属主文件常见于删除用户后遗留或攻击者删除账号以隐藏痕迹；请核实文件来源与内容。"
  fi

  # ---------- FILE-06 隐藏文件与异常命名 ----------
  chk "FILE-06" "根目录隐藏目录、临时目录隐藏文件与异常命名文件检查" 'find / -maxdepth 1 -name ".*"; find /tmp /var/tmp /dev/shm -name ".*"'
  capture "06_file_hidden.txt" 15 'echo "---root hidden---"; find / -maxdepth 1 -name ".*" ! -name "." ! -name ".." 2>/dev/null | head -n 30; echo "---tmp hidden---"; find /tmp /var/tmp /dev/shm -maxdepth 3 -name ".*" ! -name "." 2>/dev/null | head -n 40; echo "---tmp names with space---"; find /tmp /var/tmp /dev/shm -maxdepth 2 -name "* *" 2>/dev/null | head -n 20'
  local root_hidden tmp_hidden space_names
  root_hidden="$(find / -maxdepth 1 -name '.*' ! -name '.' ! -name '..' ! -name '.dockerenv' ! -name '.containerenv' 2>/dev/null | head -n 20)"
  tmp_hidden="$(find /tmp /var/tmp /dev/shm -maxdepth 3 -name '.*' ! -name '.' -not -name '.X*-unix' -not -name '.X*-lock' -not -name '.XIM-unix' -not -name '.font-unix' -not -name '.ICE-unix' -not -name '.Test-unix' -not -name '.X11-unix' -not -name '.Xauthority' -not -name '.XIM*' -not -name '.font*' 2>/dev/null | head -n 30)"
  space_names="$(find /tmp /var/tmp /dev/shm -maxdepth 2 -name '* *' 2>/dev/null | head -n 20)"
  if [ -n "$root_hidden" ]; then
    add_finding LOW FILE "根目录存在隐藏文件/目录" "$root_hidden" "核实是否为已知软件遗留（如 .dockerenv）；陌生隐藏目录建议查看其内容与创建时间。"
  fi
  if [ -n "$tmp_hidden" ]; then
    add_finding MEDIUM FILE "临时目录存在隐藏文件/目录" "$tmp_hidden" "攻击者常用 . 开头命名隐藏样本与工具；请逐一核实并提取样本后清理。"
  fi
  if [ -n "$space_names" ]; then
    add_finding LOW FILE "临时目录存在名称含空格的异常文件" "$space_names" "确认文件来源与用途；异常命名常用于规避排查脚本，非本人文件建议提取样本后清理。"
  fi

  # ---------- FILE-07 Webshell 扫描 ----------
  discover_webroots
  local st7=""
  if [ "${#WEBROOTS[@]}" -eq 0 ]; then
    st7="跳过：未发现 Web 目录（可使用 -d / --webroot 指定）"
  fi
  chk "FILE-07" "Webshell 内容特征、敏感文件名与上传目录可执行脚本扫描" 'grep -rIlEi --include="*.php|*.jsp|*.asp|*.aspx..." "<Webshell 特征正则>" <WEBROOT>; find <WEBROOT> -iregex ".*/(shell|cmd|webshell|...).(php|jsp|asp)"' "$st7"
  if [ -z "$st7" ]; then
    local tmo7=60
    [ "$MODE" = "full" ] && tmo7=180
    [ "$MODE" = "quick" ] && tmo7=20
    local root ws_hi_files ws_med_files ws_hi_detail="" ws_med_detail="" hi_n=0 med_n=0
    local wf lns wname_l="" upload_l=""
    : > "$RAW_DIR/06_file_webshell.txt"
    for root in "${WEBROOTS[@]}"; do
      printf '=== WEBROOT: %s ===\n' "$root" >> "$RAW_DIR/06_file_webshell.txt"
      ws_hi_files="$(scan_ws "$root" "$WS_HIGH_RE" "$tmo7" | head -n 60)"
      ws_med_files="$(scan_ws "$root" "$WS_MED_RE" "$tmo7" | head -n 60)"
      if [ -n "$ws_hi_files" ]; then
        while IFS= read -r wf; do
          [ -n "$wf" ] || continue
          hi_n=$((hi_n + 1))
          lns="$(grep -nIEi "$WS_HIGH_RE" "$wf" 2>/dev/null | head -n 2 | cut -c1-220)"
          ws_hi_detail="${ws_hi_detail}${ws_hi_detail:+
}[$wf]
$lns"
        done < <(printf '%s\n' "$ws_hi_files" | head -n 30)
        printf '%s\n' "$ws_hi_files" >> "$RAW_DIR/06_file_webshell.txt"
      fi
      if [ -n "$ws_med_files" ]; then
        while IFS= read -r wf; do
          [ -n "$wf" ] || continue
          med_n=$((med_n + 1))
          [ "$med_n" -le 30 ] && ws_med_detail="${ws_med_detail}${ws_med_detail:+
}$wf"
        done < <(printf '%s\n' "$ws_med_files" | head -n 30)
        printf '%s\n' "$ws_med_files" >> "$RAW_DIR/06_file_webshell.txt"
      fi
    done
    # 敏感文件名
    wname_l="$(find "${WEBROOTS[@]}" -xdev -type f \( -iname '*.php' -o -iname '*.php5' -o -iname '*.phtml' -o -iname '*.jsp' -o -iname '*.jspx' -o -iname '*.asp' -o -iname '*.aspx' -o -iname '*.ashx' -o -iname '*.asmx' -o -iname '*.cer' \) -regextype posix-extended -iregex '.*/(webshell|backdoor|chopper|b374k|wso|r57|c99|shell|cmd|hack|mm|zuo|dama|xiaoma|muma|test123)\.(php|php5|phtml|jsp|jspx|asp|aspx|ashx|asmx|cer)' 2>/dev/null | head -n 30)"
    # 上传目录中的可执行脚本
    upload_l="$(find "${WEBROOTS[@]}" -xdev -type f \( -iname '*.php' -o -iname '*.php5' -o -iname '*.phtml' -o -iname '*.jsp' -o -iname '*.jspx' -o -iname '*.asp' -o -iname '*.aspx' \) -regextype posix-extended -iregex '.*/(uploads?|uploadfiles?|upfiles?|uploadfile|attachment|attachments|images?|files?|temp|tmp)/.*' 2>/dev/null | head -n 30)"
    printf '\n--- sensitive filename ---\n%s\n--- upload dir scripts ---\n%s\n' "$wname_l" "$upload_l" >> "$RAW_DIR/06_file_webshell.txt"
    raw_add "06_file_webshell.txt" "Web 根目录: ${WEBROOTS[*]}"

    if [ "$hi_n" -gt 0 ]; then
      add_finding HIGH FILE "Webshell 高危特征命中（${hi_n} 个文件，最多展示 30 个）" "$ws_hi_detail" "立即隔离对应文件（备份后移出 Web 目录或阻断访问），比对源码确认是否为恶意文件；结合 Web 访问日志确认访问来源与时间，并排查同目录其他文件及数据库、上传功能的利用入口。注意：本项为文件特征检测，Java/内存马等无文件形态需结合中间件日志与内存排查。"
    fi
    if [ "$med_n" -gt 0 ]; then
      add_finding MEDIUM FILE "Web 脚本包含敏感函数调用（${med_n} 个文件，需人工确认）" "$ws_med_detail" "上述文件包含 eval/命令执行/Base64 解码等敏感调用，可能为正常业务代码或框架组件，也可能是 Webshell；请结合文件修改时间、业务归属与访问日志逐一核实。"
    fi
    if [ -n "$wname_l" ]; then
      add_finding MEDIUM FILE "Web 目录存在敏感文件名的脚本文件" "$wname_l" "确认是否为测试遗留或业务文件；非业务文件建议立即排查内容并清理，同时检查同目录是否还有其他可疑脚本。"
    fi
    if [ -n "$upload_l" ]; then
      add_finding MEDIUM FILE "上传/附件类目录存在可执行脚本文件" "$upload_l" "上传目录出现 php/jsp/asp 等可执行脚本高度疑似 Webshell；请立即核实并清理，同时检查上传点是否限制文件类型与执行权限。"
    fi
    if [ "$hi_n" -eq 0 ] && [ "$med_n" -eq 0 ] && [ -z "$wname_l" ] && [ -z "$upload_l" ]; then
      add_finding INFO FILE "Webshell 文件特征扫描未命中" "已扫描 Web 根目录：${WEBROOTS[*]}
未命中常见 Webshell 内容特征、敏感文件名及上传目录脚本。" "文件特征检测存在漏报可能，建议结合 Web 访问日志、中间件进程与内存马检测工具综合研判。"
    fi
  fi
}
# ============================== 模块 RTK：Rootkit 与后门痕迹 ==============================
mod_rtk() {
  # ---------- RTK-01 ld.so.preload 动态库预加载劫持 ----------
  chk "RTK-01" "动态链接器预加载与库搜索路径劫持检查（/etc/ld.so.preload、/etc/ld.so.conf.d）" 'ls -la /etc/ld.so.preload; cat /etc/ld.so.preload; grep -rnE "(/tmp/|/dev/shm/|/var/tmp/|/home/)" /etc/ld.so.conf /etc/ld.so.conf.d'
  capture "07_rtk_preload.txt" 10 'echo "---ld.so.preload---"; ls -la /etc/ld.so.preload 2>/dev/null || echo "NOT_EXISTS"; cat /etc/ld.so.preload 2>/dev/null; echo "---ld.so.conf / ld.so.conf.d---"; cat /etc/ld.so.conf 2>/dev/null; ls -la /etc/ld.so.conf.d/ 2>/dev/null; echo "---suspicious lib path---"; grep -rnE "(/tmp/|/dev/shm/|/var/tmp/|/home/)" /etc/ld.so.conf /etc/ld.so.conf.d 2>/dev/null'
  if [ -e /etc/ld.so.preload ]; then
    local lp_content lp_stat
    lp_content="$(cat /etc/ld.so.preload 2>/dev/null | head -n 10)"
    lp_stat="$(ls -la /etc/ld.so.preload 2>/dev/null; echo "内容: ${lp_content:-（空文件）}")"
    add_finding HIGH RTK "存在 /etc/ld.so.preload 动态库预加载文件（用户态 Rootkit 常见手法）" "$lp_stat" "正常 Linux 主机不应存在该文件；请检查其列出的 .so 库是否可信，备份后移除该文件并排查写入来源；对应 .so 建议提取样本离线分析。"
  fi
  local lsc_hit
  lsc_hit="$(grep -rnE '(/tmp/|/dev/shm/|/var/tmp/|/home/)' /etc/ld.so.conf /etc/ld.so.conf.d 2>/dev/null | head -n 20)"
  if [ -n "$lsc_hit" ]; then
    add_finding MEDIUM RTK "动态库搜索路径引用了可写目录" "$lsc_hit" "动态库搜索路径指向 /tmp、/home 等可写目录时，攻击者可放置同名恶意 .so 劫持程序；请恢复默认配置。"
  fi

  # ---------- RTK-02 隐藏进程检测 ----------
  local st2=""
  have ps || st2="跳过：系统缺少 ps 命令"
  chk "RTK-02" "隐藏进程检测（/proc 目录与 ps 进程列表比对）" 'ls -d /proc/[0-9]* | sed "s#/proc/##" | sort -n > proc.txt; ps -eo pid= | sort -n > ps.txt; comm -23 proc.txt ps.txt' "$st2"
  if [ -z "$st2" ]; then
    local pids_proc="$WORK_DIR/proc_pids.txt" pids_ps="$WORK_DIR/ps_pids.txt" hidden_pids hidden_l="" p comm
    ls -d /proc/[0-9]* 2>/dev/null | sed 's#/proc/##' | sort -n > "$pids_proc"
    ps -eo pid= 2>/dev/null | tr -d ' ' | grep -E '^[0-9]+$' | sort -n > "$pids_ps"
    hidden_pids="$(comm -23 "$pids_proc" "$pids_ps" 2>/dev/null | head -n 50)"
    for p in $hidden_pids; do
      [ -d "/proc/$p" ] || continue
      if ps -o pid= -p "$p" >/dev/null 2>&1; then continue; fi
      comm="$(cat "/proc/$p/comm" 2>/dev/null)"
      [ -n "$comm" ] || continue
      hidden_l="${hidden_l}${hidden_l:+
}PID=$p  COMM=$comm  CMD=$(pid_cmd "$p")"
    done
    if [ -n "$hidden_l" ]; then
      add_finding HIGH RTK "发现 ps 不可见的隐藏进程（疑似内核态 Rootkit）" "$hidden_l" "高度疑似主机已被植入 Rootkit；建议立即对内存与磁盘取证，评估后离线/重启至救援环境排查，避免在原机直接终止进程打草惊蛇。"
    fi
  fi

  # ---------- RTK-03 /dev 异常文件与常见 Rootkit 特征 ----------
  chk "RTK-03" "/dev 目录非常规普通文件与常见 Rootkit 文件检查" 'find /dev -xdev -type f; ls /usr/lib/libprocesshider.so 等'
  capture "07_rtk_dev.txt" 10 'echo "---regular files under /dev---"; find /dev -xdev -type f -printf "%M %u %6s  %TY-%Tm-%Td %TH:%TM  %p\n" 2>/dev/null | head -n 40; echo "---common rootkit files---"; ls -la /usr/lib/libprocesshider.so /usr/local/lib/libprocesshider.so /usr/lib/libselinux.so.bak /usr/bin/ld.so.preload 2>/dev/null; echo "---hidden dirs in /tmp---"; find /tmp /dev/shm -maxdepth 2 -name ".*" -type d 2>/dev/null | head -n 20'
  local dev_elf="" dev_files="" f magic
  while IFS= read -r f; do
    [ -f "$f" ] || continue
    magic="$(od -An -tx1 -N4 "$f" 2>/dev/null | tr -d ' \n')"
    if [ "$magic" = "7f454c46" ]; then
      dev_elf="${dev_elf}${dev_elf:+
}$f"
    else
      dev_files="${dev_files}${dev_files:+
}$(ls -ld "$f" 2>/dev/null | awk '{print $1, $3, $5}')  $f"
    fi
  done < <(find /dev -xdev -type f 2>/dev/null | head -n 40)
  local rk_files
  rk_files="$(ls /usr/lib/libprocesshider.so /usr/local/lib/libprocesshider.so /usr/lib/libselinux.so.bak /usr/bin/ld.so.preload 2>/dev/null)"
  if [ -n "$dev_elf" ]; then
    add_finding HIGH RTK "/dev 目录发现 ELF 可执行文件（疑似隐藏的恶意样本）" "$dev_elf" "/dev 下不应存放普通 ELF 文件；请提取样本并排查创建来源、关联进程与启动项。"
  fi
  if [ -n "$dev_files" ]; then
    add_finding MEDIUM RTK "/dev 目录发现非常规普通文件" "$dev_files" "确认文件用途与来源（stat 查看时间、lsof 查看是否被进程占用）；来源不明的文件建议提取样本后清理。"
  fi
  if [ -n "$rk_files" ]; then
    add_finding HIGH RTK "发现常见 Rootkit/进程隐藏组件特征文件" "$rk_files" "高度疑似主机存在用户态 Rootkit（如 libprocesshider）；请立即取证并排查 ld.so.preload、相关 .so 文件与加载它们的进程。"
  fi
}

# ============================== 模块 LOG：日志与命令历史 ==============================
# 命令历史可疑特征（全局）
HIST_CAT=("反弹 Shell" "下载执行" "权限维持" "痕迹清理" "提权与漏洞利用" "扫描与渗透工具" "敏感文件访问" "编码/解码执行")
HIST_LVL=("HIGH" "MEDIUM" "MEDIUM" "HIGH" "MEDIUM" "MEDIUM" "MEDIUM" "MEDIUM")
HIST_RE=(
  'bash[[:space:]]+-i|/dev/(tcp|udp)/|(nc|ncat|netcat)[[:space:]].*( -e |--exec)|socat[[:space:]].*(exec:|EXEC:)|mkfifo[[:space:]].*(nc|ncat|/tmp|/dev/shm)|(python|perl|ruby|php)[0-9.]*[[:space:]]+-[ce].*(socket|fsockopen|IO::Socket|TCPSocket)|openssl[[:space:]]+s_client[[:space:]]+-connect'
  '(^|[[:space:];|&])(wget|curl|tftp|ftpget|ftp)[[:space:]].*(https?://|ftp://)|certutil[[:space:]]+-urlcache|(wget|curl)[^|]*\|[[:space:]]*(ba|z|da)?sh'
  'authorized_keys|useradd|usermod[[:space:]].*(-G|--groups|-aG)|/etc/sudoers|visudo|crontab[[:space:]]+-[er]|systemctl[[:space:]]+(enable|daemon-reload)|/etc/rc\.local|ld\.so\.preload|chattr[[:space:]]+\+i|ssh-keygen|chmod[[:space:]]+([0-7]*[4-7][0-7]{3}|\+s|u\+s)'
  'history[[:space:]]+-c|unset[[:space:]]+HISTFILE|HISTFILE=/dev/null|HISTSIZE=0|rm[[:space:]].*(\.bash_history|/var/log/|wtmp|btmp)|shred[[:space:]]|(>|truncate[[:space:]]+-s[[:space:]]+0[[:space:]]+)/var/log|sed[[:space:]]+-i.*(/var/log|bash_history)'
  'sudo[[:space:]]+-l|find[[:space:]]+/.*-perm[[:space:]]+-4000|linpeas|mimipenguin|dirtycow|CVE-[0-9]{4}-[0-9]+|msfconsole|meterpreter|msfvenom|getshell'
  '(^|[[:space:];|&/])(nmap|masscan|fscan|gobuster|dirsearch|proxychains|frpc|frps|chisel|hydra|sqlmap|nuclei|xray|goby|impacket|psexec|wmiexec|smbexec)[[:space:]]'
  '(cat|less|more|head|tail|cp|tar|zip|scp|base64|xxd|strings|grep)[[:space:]].*(/etc/shadow|/etc/gshadow|/etc/sudoers)|/etc/shadow'
  'base64[[:space:]]+(-d|--decode)|xxd[[:space:]]+-r|eval[[:space:]]|printf[[:space:]].*\\x[0-9a-f]{2}'
)
HIST_ADVICE="命令历史是事后溯源的重要线索，但可能被清理或伪造；请结合登录记录、进程与网络日志交叉验证，并确认相关命令是否为授权运维操作。"

mod_log() {
  # ---------- LOG-01 日志文件完整性 ----------
  chk "LOG-01" "系统日志文件完整性与可用性检查（secure/auth.log、messages、wtmp、btmp、lastlog）" 'ls -l /var/log/secure /var/log/auth.log /var/log/messages /var/log/syslog /var/log/wtmp /var/log/btmp /var/log/lastlog'
  capture "08_log_files.txt" 10 'for f in /var/log/secure /var/log/auth.log /var/log/messages /var/log/syslog /var/log/cron /var/log/wtmp /var/log/btmp /var/log/lastlog /var/log/faillog /var/log/audit/audit.log; do if [ -e "$f" ]; then stat -c "%s bytes  mtime=%y  %n" "$f" 2>/dev/null; else echo "MISSING  $f"; fi; done; echo "---log dir---"; ls -la /var/log/ 2>/dev/null | head -n 40; echo "---services---"; systemctl is-active rsyslog 2>/dev/null; systemctl is-active systemd-journald 2>/dev/null; systemctl is-active auditd 2>/dev/null'
  local uplift authlog=""
  uplift="$(cut -d. -f1 /proc/uptime 2>/dev/null)"
  [ -r /var/log/secure ] && authlog="/var/log/secure"
  [ -z "$authlog" ] && [ -r /var/log/auth.log ] && authlog="/var/log/auth.log"
  if [ -z "$authlog" ]; then
    add_finding LOW LOG "未找到 SSH 认证日志文件（/var/log/secure 或 /var/log/auth.log）" "已检查 /var/log/secure、/var/log/auth.log 均不存在或不可读。" "确认 rsyslog/journald 日志服务是否正常；若日志被删除，重点排查清理行为（history、计划任务、logrotate 异常）。"
  elif [ "$(file_size "$authlog")" = "0" ] && [ "${uplift:-0}" -gt 86400 ] 2>/dev/null; then
    add_finding MEDIUM LOG "SSH 认证日志文件为空，疑似被清空" "$authlog 大小为 0 字节；系统已运行 ${uplift} 秒。" "检查日志服务状态与 logrotate 配置，确认是否被手工清空；如被清空，结合 journald、进程与网络记录还原登录痕迹。"
  fi
  if [ -f /var/log/wtmp ] && [ "$(file_size /var/log/wtmp)" = "0" ] && [ "${uplift:-0}" -gt 86400 ] 2>/dev/null; then
    add_finding MEDIUM LOG "登录记录文件 /var/log/wtmp 为空，疑似被清空" "wtmp 大小为 0 字节；系统已运行 ${uplift} 秒。" "清空 wtmp/btmp/lastlog 是攻击者清除痕迹的常见手法；请结合 journald、应用日志与网络设备日志还原登录记录。"
  fi

  # ---------- LOG-02 SSH 认证日志分析 ----------
  local st2=""
  [ -z "$authlog" ] && st2="跳过：未找到认证日志文件"
  chk "LOG-02" "SSH 认证日志分析：登录成功/失败统计、爆破后成功登录迹象、账号变更、口令修改、sudo 敏感命令" "grep -aE 'Accepted |Failed password|Invalid user|useradd|passwd changed|sudo:.*COMMAND=' /var/log/secure 或 auth.log" "$st2"
  capture "08_log_auth.txt" 30 'LOG=""; [ -r /var/log/secure ] && LOG=/var/log/secure; [ -z "$LOG" ] && [ -r /var/log/auth.log ] && LOG=/var/log/auth.log; [ -z "$LOG" ] && { echo NO_AUTHLOG; exit 0; }; echo "AUTHLOG=$LOG"; echo "---Accepted (last 60)---"; grep -aE "Accepted (password|publickey|keyboard-interactive)" "$LOG" 2>/dev/null | tail -n 60; echo "---Failed/Invalid (last 60)---"; grep -aE "Failed (password|publickey)|Invalid user" "$LOG" 2>/dev/null | tail -n 60; echo "---account changes---"; grep -aEi "useradd|userdel|usermod|groupadd|groupdel|gpasswd|new user|new group" "$LOG" 2>/dev/null | tail -n 40; echo "---password changes---"; grep -aEi "passwd.*(changed|updated)|chpasswd|password changed for" "$LOG" 2>/dev/null | tail -n 30; echo "---sudo---"; grep -a "sudo:.*COMMAND=" "$LOG" 2>/dev/null | tail -n 60; echo "---su---"; grep -a "su: " "$LOG" 2>/dev/null | tail -n 30'
  if [ -z "$st2" ]; then
    local AL="$WORK_DIR/authlog.txt"
    tail -n 50000 "$authlog" > "$AL" 2>/dev/null || : > "$AL"
    local acc_lines fail_lines fail_total fail_stats acc_total acc_stats brute_ips brute_success="" ip cnt line
    acc_lines="$(grep -aE 'Accepted (password|publickey|keyboard-interactive)' "$AL" 2>/dev/null | tail -n 500)"
    acc_total="$(printf '%s\n' "$acc_lines" | grep -c 'Accepted' || true)"
    if [ "${acc_total:-0}" -gt 0 ]; then
      acc_stats="$(printf '%s\n' "$acc_lines" | awk '{u="";h="";for(i=1;i<=NF;i++){if($i=="for")u=$(i+1); if($i=="from")h=$(i+1)} print h"\t"u}' | sort | uniq -c | sort -rn | head -n 12 | awk '{printf "%-6s 次  %s  %s\n",$1,$2,$3}')"
      add_finding INFO LOG "SSH 成功登录记录统计（最近 ${acc_total} 条 Accepted）" "${acc_stats}
--- 最近 6 条明细 ---
$(printf '%s\n' "$acc_lines" | tail -n 6 | cut -c1-240)" "逐条核对登录来源 IP、账号与时间是否与实际运维相符；root 直接登录与陌生来源 IP 应重点确认，必要时修改口令、清理公钥并封禁来源。"
    fi
    fail_lines="$(grep -aE 'Failed (password|publickey)|Invalid user' "$AL" 2>/dev/null | tail -n 5000)"
    fail_total="$(printf '%s\n' "$fail_lines" | grep -c . || true)"
    if [ "${fail_total:-0}" -gt 0 ]; then
      fail_stats="$(printf '%s\n' "$fail_lines" | awk '{h="";for(i=1;i<=NF;i++){if($i=="from")h=$(i+1)} if(h!="")print h}' | sort | uniq -c | sort -rn | head -n 10 | awk '{printf "%-6s 次  %s\n",$1,$2}')"
      brute_ips="$(printf '%s\n' "$fail_lines" | awk '{h="";for(i=1;i<=NF;i++){if($i=="from")h=$(i+1)} if(h!="")print h}' | sort | uniq -c | awk '$1+0 >= 10 {print $2}')"
      for ip in $brute_ips; do
        line="$(printf '%s\n' "$acc_lines" | grep -F "from $ip " | tail -n 1)"
        if [ -n "$line" ]; then
          cnt="$(printf '%s\n' "$fail_lines" | awk -v x="$ip" '{for(i=1;i<=NF;i++){if($i=="from" && $(i+1)==x){c++}}} END{print c+0}')"
          brute_success="${brute_success}来源 IP=$ip  失败 ${cnt} 次后出现成功登录：
  $(printf '%s' "$line" | cut -c1-260)"$'\n'
        fi
      done
      if [ -n "$brute_success" ]; then
        add_finding HIGH LOG "SSH 存在“多次登录失败后成功登录”的疑似爆破成功记录" "$brute_success" "高度疑似口令被爆破成功；请立即核实对应账号与登录时间，冻结账号并重置强口令（同时更换该主机上其他相同口令）、清理可疑公钥与计划任务，封禁来源 IP 并排查该会话后续操作（历史命令、进程、外联）。"
      fi
      add_finding LOW LOG "存在 SSH 登录失败记录（共 ${fail_total} 条，Top 来源见详情）" "$fail_stats" "如主机对公网开放则属常见扫描爆破，建议收敛暴露面、限制来源 IP、禁用口令登录；若某 IP 失败后成功登录请按高危处置。"
    fi
    local accchg pwchg sudo_susp
    accchg="$(grep -aEi 'useradd|userdel|usermod|groupadd|groupdel|gpasswd|new user|new group' "$AL" 2>/dev/null | tail -n 20)"
    if [ -n "$accchg" ]; then
      add_finding MEDIUM LOG "系统日志发现账号/用户组变更记录" "$accchg" "核实是否为授权运维操作；若非授权，立即排查新增账号、组成员变更及提权记录。"
    fi
    pwchg="$(grep -aEi 'passwd.*(changed|updated)|chpasswd|password changed for' "$AL" 2>/dev/null | tail -n 15)"
    if [ -n "$pwchg" ]; then
      add_finding MEDIUM LOG "系统日志发现口令修改记录" "$pwchg" "核实改密操作是否经授权；若非授权，立即重置相关账号口令并排查登录来源。"
    fi
    sudo_susp="$(grep -a 'sudo:.*COMMAND=' "$AL" 2>/dev/null | grep -Ei 'cat .*(/etc/shadow|/etc/passwd)|(less|more|vi|vim|nano|cp|tar|base64|xxd|scp|nc|curl|wget) .*(/etc/shadow|/etc/passwd|/etc/sudoers)|chmod .*(777|\+s|u\+s)|chown .*root|useradd|usermod|passwd |visudo|systemctl (stop|disable|mask)|service .* stop|iptables -F|setenforce 0|history -c|/dev/tcp|bash -i|authorized_keys|crontab' | tail -n 15)"
    if [ -n "$sudo_susp" ]; then
      add_finding MEDIUM LOG "sudo 日志中发现敏感命令执行记录" "$sudo_susp" "核实这些 sudo 操作是否经授权；敏感文件读取、权限修改、服务停止等行为可能为提权或清理痕迹，请结合对应用户与时间段排查。"
    fi
  fi

  # ---------- LOG-03 cron 日志 ----------
  local st3=""
  if [ ! -r /var/log/cron ] && [ ! -r /var/log/syslog ] && [ ! -r /var/log/messages ]; then
    st3="跳过：未找到 cron/syslog/messages 日志文件"
  fi
  chk "LOG-03" "计划任务执行日志（cron）中的可疑命令检查" "grep -aE 'CMD \(' /var/log/cron /var/log/syslog /var/log/messages | grep -Ei 'curl|wget|base64|/tmp/|/dev/shm|nc '" "$st3"
  capture "08_log_cron.txt" 15 'for f in /var/log/cron /var/log/syslog /var/log/messages; do [ -r "$f" ] || continue; echo "--- $f ---"; grep -aE "CMD \(" "$f" 2>/dev/null | grep -Ei "(curl|wget|base64|/tmp/|/var/tmp/|/dev/shm/|nc[[:space:]]|bash -i|python|perl)" | tail -n 30; done'
  if [ -z "$st3" ]; then
    local cron_hits=""
    for f in /var/log/cron /var/log/syslog /var/log/messages; do
      [ -r "$f" ] || continue
      local h
      h="$(grep -aE 'CMD \(' "$f" 2>/dev/null | grep -Ei '(curl|wget|base64|/tmp/|/var/tmp/|/dev/shm/|nc[[:space:]]|bash -i|python|perl)' | tail -n 10)"
      [ -n "$h" ] && cron_hits="${cron_hits}${cron_hits:+
}[$f]
$h"
    done
    if [ -n "$cron_hits" ]; then
      add_finding MEDIUM LOG "计划任务执行日志中发现可疑命令记录" "$cron_hits" "确认这些 cron 命令的来源脚本与授权情况；非授权任务立即删除对应计划任务并排查写入者，注意 cron 默认以 root 执行。"
    fi
  fi

  # ---------- LOG-04 命令历史 ----------
  chk "LOG-04" "用户命令历史检查（.bash_history/.zsh_history 等）：可疑命令、历史被清空或指向 /dev/null" 'grep -nEi "<可疑特征>" /root/.*history /home/*/.*history; ls -la /root/.*history'
  capture "08_log_history.txt" 20 'for h in /root /home/*; do [ -d "$h" ] || continue; for f in "$h"/.bash_history "$h"/.zsh_history "$h"/.sh_history "$h"/.python_history "$h"/.mysql_history; do [ -e "$f" ] || [ -L "$f" ] || continue; echo "=== $f  size=$(stat -c %s "$f" 2>/dev/null)  mtime=$(stat -c %y "$f" 2>/dev/null | cut -d. -f1) ==="; tail -n 60 "$f" 2>/dev/null | cut -c1-240; done; done'
  local hf home null_l empty_l
  local -a hd=()
  local i
  for i in "${!HIST_CAT[@]}"; do hd[$i]=""; done
  null_l=""; empty_l=""
  local hfiles=()
  for home in /root /home/*; do
    [ -d "$home" ] || continue
    for hf in "$home/.bash_history" "$home/.zsh_history" "$home/.sh_history" "$home/.python_history" "$home/.mysql_history"; do
      [ -e "$hf" ] || [ -L "$hf" ] || continue
      hfiles+=("$hf")
    done
  done
  for hf in "${hfiles[@]}"; do
    if [ -L "$hf" ]; then
      local tgt; tgt="$(readlink -f "$hf" 2>/dev/null)"
      case "$tgt" in
        /dev/null|/dev/zero)
          null_l="${null_l}${hf} -> $(readlink "$hf" 2>/dev/null)"$'\n' ;;
      esac
      continue
    fi
    [ -f "$hf" ] || continue
    if [ "$(file_size "$hf")" = "0" ] && [ -s "$hf" ] 2>/dev/null; then :; fi
    if [ ! -s "$hf" ]; then
      empty_l="${empty_l}${hf}  (mtime=$(file_mtime "$hf"))"$'\n'
      continue
    fi
    # 跳过二进制/压缩历史文件
    case "$(basename "$hf")" in .zsh_history) ;; esac
    for i in "${!HIST_CAT[@]}"; do
      local m
      m="$(grep -aInEi -- "${HIST_RE[$i]}" "$hf" 2>/dev/null | head -n 6 | cut -c1-230)"
      if [ -n "$m" ]; then
        hd[$i]="${hd[$i]}${hd[$i]:+
}[$hf]
$m"
      fi
    done
  done
  if [ -n "$null_l" ]; then
    add_finding HIGH LOG "命令历史文件被指向 /dev/null 或设备文件（疑似痕迹清理）" "$null_l" "将历史记录指向 /dev/null 会隐藏后续操作；请检查该账号的 ~/.bashrc、/etc/profile 等启动脚本是否被植入同类配置，并结合其他日志还原操作。"
  fi
  if [ -n "$empty_l" ]; then
    add_finding LOW LOG "以下账号的命令历史文件为空（可能被清空或未启用历史记录）" "$empty_l" "确认账号是否为交互登录账号；若为常用账号且历史为空，重点排查是否被清理（history -c、重定向 /dev/null、删除文件）。"
  fi
  for i in "${!HIST_CAT[@]}"; do
    if [ -n "${hd[$i]}" ]; then
      add_finding "${HIST_LVL[$i]}" LOG "命令历史命中可疑特征：${HIST_CAT[$i]}" "${hd[$i]}" "$HIST_ADVICE"
    fi
  done
}
# ============================== 模块 BAS：安全基线配置 ==============================
mod_bas() {
  # ---------- BAS-01 SELinux / AppArmor ----------
  chk "BAS-01" "SELinux / AppArmor 强制访问控制状态检查" 'getenforce; sestatus; aa-status'
  capture "09_bas_mac.txt" 10 'echo "---selinux---"; if command -v getenforce >/dev/null 2>&1; then getenforce 2>/dev/null; grep -E "^(SELINUX|SELINUXTYPE)=" /etc/selinux/config 2>/dev/null; else echo "selinux-tool-not-found"; fi; echo "---apparmor---"; if command -v aa-status >/dev/null 2>&1; then aa-status --enabled >/dev/null 2>&1 && echo "apparmor: enabled" || echo "apparmor: disabled"; else echo "apparmor-tool-not-found"; fi; [ -d /sys/kernel/security/apparmor ] && echo "apparmor-fs: present" || echo "apparmor-fs: absent"'
  local se=""
  if have getenforce; then
    se="$(getenforce 2>/dev/null)"
    case "$se" in
      Permissive) add_finding LOW BAS "SELinux 处于 Permissive（仅告警不拦截）模式" "getenforce = Permissive" "建议在业务验证后切换为 Enforcing（setenforce 1 并修改 /etc/selinux/config）。" ;;
      Disabled)   add_finding LOW BAS "SELinux 已禁用" "getenforce = Disabled" "建议评估后启用 SELinux 以提升主机层访问控制能力。" ;;
    esac
  else
    if [ -d /sys/kernel/security/apparmor ] || have aa-status; then
      if ! { aa-status --enabled >/dev/null 2>&1; }; then
        add_finding LOW BAS "AppArmor 未启用" "aa-status --enabled 返回未启用" "建议启用 AppArmor 并为关键服务加载配置文件。"
      fi
    fi
  fi

  # ---------- BAS-02 SSH 服务安全配置 ----------
  local st2=""
  if [ ! -f /etc/ssh/sshd_config ] && ! have sshd; then st2="跳过：未检测到 OpenSSH 服务端"; fi
  chk "BAS-02" "SSH 服务安全配置检查（root 登录、口令登录、空口令、AuthorizedKeysFile、转发等）" 'sshd -T | grep -E "^(permitrootlogin|passwordauthentication|permitemptypasswords|authorizedkeysfile|permituserenvironment|gatewayports|allowtcpforwarding|port)"; cat /etc/ssh/sshd_config' "$st2"
  capture "09_bas_sshd.txt" 10 'echo "---sshd -T---"; (sshd -T 2>/dev/null || /usr/sbin/sshd -T 2>/dev/null) | grep -E "^(permitrootlogin|passwordauthentication|permitemptypasswords|authorizedkeysfile|permituserenvironment|gatewayports|allowtcpforwarding|x11forwarding|maxauthtries|port|permitopen|forcecommand) " | head -n 30; echo "---sshd_config---"; grep -vE "^[[:space:]]*(#|$)" /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf 2>/dev/null | head -n 60; echo "---mtime---"; stat -c "%y %n" /etc/ssh/sshd_config 2>/dev/null'
  if [ -z "$st2" ]; then
    local sshdT="$WORK_DIR/sshdT.txt"
    (sshd -T 2>/dev/null || /usr/sbin/sshd -T 2>/dev/null) > "$sshdT" 2>/dev/null || true
    sshd_val() {
      local k="$1" v=""
      if [ -s "$sshdT" ]; then v="$(awk -v k="$k" '$1==k {print $2; exit}' "$sshdT")"; fi
      if [ -z "$v" ] && [ -r /etc/ssh/sshd_config ]; then
        v="$(grep -iE "^[[:space:]]*$k[[:space:]]+" /etc/ssh/sshd_config 2>/dev/null | tail -n 1 | awk '{print $2}')"
      fi
      printf '%s' "$v"
    }
    local v
    v="$(sshd_val permitrootlogin)"
    case "$v" in yes) add_finding MEDIUM BAS "SSH 允许 root 账号直接登录" "PermitRootLogin yes" "建议改为 prohibit-password 或 no，运维改用普通账号登录后 sudo 提权，并限制 SSH 来源 IP。" ;; esac
    v="$(sshd_val permitemptypasswords)"
    case "$v" in yes) add_finding HIGH BAS "SSH 允许空口令登录" "PermitEmptyPasswords yes" "立即改为 no，并检查是否存在空口令账号（/etc/shadow 第二字段为空）。" ;; esac
    v="$(sshd_val passwordauthentication)"
    case "$v" in yes) add_finding LOW BAS "SSH 允许口令认证登录" "PasswordAuthentication yes" "建议改为密钥认证并关闭口令登录，可显著降低被爆破风险。" ;; esac
    v="$(sshd_val authorizedkeysfile)"
    case "$v" in
      ''|.ssh/authorized_keys|.ssh/authorized_keys\ .ssh/authorized_keys2|.ssh/authorized_keys2) ;;
      *) add_finding MEDIUM BAS "SSH AuthorizedKeysFile 使用了非默认路径" "AuthorizedKeysFile $v" "非默认公钥路径可能被攻击者用于隐蔽持久化；请确认是否为业务所需并核查对应文件。" ;;
    esac
    v="$(sshd_val permituserenvironment)"
    case "$v" in yes) add_finding MEDIUM BAS "SSH 允许加载用户环境变量文件（PermitUserEnvironment yes）" "PermitUserEnvironment yes" "攻击者可利用 ~/.ssh/environment 设置 LD_PRELOAD 等实现持久化；建议改为 no。" ;; esac
    v="$(sshd_val gatewayports)"
    case "$v" in yes) add_finding MEDIUM BAS "SSH 开启了 GatewayPorts（允许远程端口转发对外监听）" "GatewayPorts yes" "可能被用于搭建隧道/内网穿透；如无业务需要建议改为 no。" ;; esac
    v="$(sshd_val allowtcpforwarding)"
    case "$v" in yes) add_finding LOW BAS "SSH 允许 TCP 端口转发（AllowTcpForwarding yes）" "AllowTcpForwarding yes" "如无隧道业务需要建议改为 no 或限制为 local。" ;; esac
    local ssh_recent=""
    for f in /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf; do
      [ -f "$f" ] || continue
      is_recent "$f" "$WATCH_DAYS" && ssh_recent="${ssh_recent}$(printf '%-45s 修改时间: %s' "$f" "$(file_mtime "$f")")"$'\n'
    done
    if [ -n "$ssh_recent" ]; then
      add_finding MEDIUM BAS "SSH 服务配置在近 ${WATCH_DAYS} 天内被修改" "$ssh_recent" "核实是否为正常运维调整；攻击者修改 SSH 配置（如 PermitRootLogin yes、AuthorizedKeysFile 指向异常路径）常用于持久化。"
    fi
  fi

  # ---------- BAS-03 口令策略与 ASLR ----------
  chk "BAS-03" "口令策略（/etc/login.defs、pwquality）与内核 ASLR 参数检查" 'grep -E "^(PASS_MAX_DAYS|PASS_MIN_DAYS|PASS_MIN_LEN|PASS_WARN_AGE)" /etc/login.defs; cat /etc/security/pwquality.conf; cat /proc/sys/kernel/randomize_va_space'
  capture "09_bas_policy.txt" 10 'grep -E "^(PASS_MAX_DAYS|PASS_MIN_DAYS|PASS_MIN_LEN|PASS_WARN_AGE)" /etc/login.defs 2>/dev/null; echo "---pwquality---"; grep -vE "^[[:space:]]*(#|$)" /etc/security/pwquality.conf 2>/dev/null | head -n 20; echo "---aslr---"; cat /proc/sys/kernel/randomize_va_space 2>/dev/null'
  local pmax pmin plen
  pmax="$(awk '/^PASS_MAX_DAYS/{print $2}' /etc/login.defs 2>/dev/null)"
  pmin="$(awk '/^PASS_MIN_DAYS/{print $2}' /etc/login.defs 2>/dev/null)"
  plen="$(awk '/^PASS_MIN_LEN/{print $2}' /etc/login.defs 2>/dev/null)"
  if [ -n "$pmax" ] && [ "$pmax" -gt 90 ] 2>/dev/null; then
    add_finding LOW BAS "口令最长有效期设置过长（PASS_MAX_DAYS=${pmax}）" "login.defs: PASS_MAX_DAYS ${pmax}" "建议设置不超过 90 天并配合口令复杂度策略（pwquality/PAM）。"
  fi
  if [ -n "$plen" ] && [ "$plen" -lt 8 ] 2>/dev/null; then
    add_finding LOW BAS "口令最小长度不足（PASS_MIN_LEN=${plen}）" "login.defs: PASS_MIN_LEN ${plen}" "建议将口令最小长度设置为 8 位以上，并启用复杂度要求。"
  fi
  if [ -n "$pmin" ] && [ "$pmin" -eq 0 ] 2>/dev/null; then
    add_finding LOW BAS "口令最短使用期限为 0（PASS_MIN_DAYS=0）" "login.defs: PASS_MIN_DAYS 0" "允许用户立即反复改密以绕过历史口令限制，建议设置为 1 天以上。"
  fi
  local aslr
  aslr="$(cat /proc/sys/kernel/randomize_va_space 2>/dev/null)"
  if [ -n "$aslr" ] && [ "$aslr" != "2" ]; then
    add_finding LOW BAS "内核 ASLR 未完全开启（randomize_va_space=${aslr}）" "randomize_va_space=${aslr}（建议值 2）" "建议执行 sysctl -w kernel.randomize_va_space=2 并写入 /etc/sysctl.conf。"
  fi

  # ---------- BAS-04 审计与日志服务 ----------
  local st4=""
  if ! have systemctl; then st4="跳过：系统无 systemctl"; fi
  if [ -z "$st4" ] && [ -z "$(systemctl is-active systemd-journald 2>/dev/null)" ]; then st4="跳过：systemctl 无返回（非 systemd 运行环境）"; fi
  chk "BAS-04" "审计服务（auditd）与系统日志服务运行状态检查" 'systemctl is-active auditd rsyslog systemd-journald; auditctl -l' "$st4"
  capture "09_bas_audit.txt" 10 'echo "auditd=$(systemctl is-active auditd 2>/dev/null)"; echo "rsyslog=$(systemctl is-active rsyslog 2>/dev/null)"; echo "journald=$(systemctl is-active systemd-journald 2>/dev/null)"; echo "---audit rules---"; auditctl -l 2>/dev/null | head -n 30'
  if [ -z "$st4" ]; then
    local ad rs jd
    ad="$(systemctl is-active auditd 2>/dev/null)"
    rs="$(systemctl is-active rsyslog 2>/dev/null)"
    jd="$(systemctl is-active systemd-journald 2>/dev/null)"
    if [ "$IS_CONTAINER" -eq 0 ] && [ -n "$ad" ] && [ "$ad" != "active" ]; then
      add_finding LOW BAS "未启用 auditd 审计服务" "auditd=$(systemctl is-active auditd 2>/dev/null)" "审计服务可记录命令执行、文件变更等关键行为，提升事后溯源能力；建议评估后启用并配置审计规则。"
    fi
    if [ -n "$rs$jd" ] && [ "$rs" != "active" ] && [ "$jd" != "active" ]; then
      add_finding LOW BAS "系统日志服务（rsyslog / systemd-journald）未运行" "rsyslog=${rs:-unknown}  systemd-journald=${jd:-unknown}" "确认日志服务状态，避免登录与系统事件无记录可查。"
    fi
  fi
}

# ============================== 主流程 ==============================
MOD_FN=(mod_sys mod_acc mod_pro mod_net mod_per mod_file mod_rtk mod_log mod_bas)

main() {
  parse_args "$@"
  init_run

  say ""
  say "${C_BOLD}==================================================================${C_RESET}"
  say "${C_BOLD}  ${BH_NAME}  v${BH_VER}${C_RESET}"
  say "${C_BOLD}==================================================================${C_RESET}"
  say "  目标主机 : ${HOST_RAW}  (${INFO_IP})"
  say "  操作系统 : ${INFO_OS}"
  say "  内核版本 : ${INFO_KERNEL}  (${INFO_ARCH})"
  say "  执行用户 : $(id -un 2>/dev/null)  $([ "$IS_ROOT" -eq 1 ] && echo '[root]' || echo '[非 root，部分检查项受限]')"
  say "  排查模式 : ${MODE}   日志回溯: ${LOG_DAYS} 天   变更回溯: ${WATCH_DAYS} 天"
  say "  输出目录 : ${RESULT_DIR}"
  say ""

  local i total="${#MOD_IDS[@]}" t0 t1 dt
  for i in "${!MOD_IDS[@]}"; do
    t0="$(date +%s)"
    step "[$((i + 1))/${total}] ${MOD_NAMES[$i]} (${MOD_IDS[$i]}) ..."
    "${MOD_FN[$i]}"
    t1="$(date +%s)"
    dt=$((t1 - t0))
    MOD_DUR[$i]="${dt}s"
    ok "[$((i + 1))/${total}] ${MOD_NAMES[$i]} 完成（${dt}s）"
  done

  T_END="$(date +%s)"

  generate_reports
  rm -rf "$WORK_DIR" 2>/dev/null

  print_console_summary
}

print_console_summary() {
  local risk risk_c
  if [ "$HIGH_N" -gt 0 ]; then risk="高危"; risk_c="$C_RED"
  elif [ "$MED_N" -gt 0 ]; then risk="中危"; risk_c="$C_YEL"
  elif [ "$LOW_N" -gt 0 ]; then risk="低危"; risk_c="$C_BLU"
  else risk="未见明显风险"; risk_c="$C_GRN"; fi
  local dur=$((T_END - T_START))
  say ""
  say "${C_BOLD}------------------------------- 排查结论 -------------------------------${C_RESET}"
  say "  风险等级 : ${risk_c}${C_BOLD}【${risk}】${C_RESET}"
  say "  发现统计 : ${C_RED}高危 ${HIGH_N}${C_RESET}  |  ${C_YEL}中危 ${MED_N}${C_RESET}  |  ${C_BLU}低危 ${LOW_N}${C_RESET}  |  ${C_GRY}提示 ${INFO_N}${C_RESET}"
  say "  检查项   : 共 $((CHK_OK_N + CHK_SKIP_N)) 项（已执行 ${CHK_OK_N}，跳过 ${CHK_SKIP_N}）"
  say "  排查耗时 : ${dur} 秒"
  if [ "$HIGH_N" -gt 0 ]; then
    say ""
    say "  ${C_RED}${C_BOLD}高危发现（请优先处置）：${C_RESET}"
    local j n=0
    for j in "${!F_LEVEL[@]}"; do
      if [ "${F_LEVEL[$j]}" = "HIGH" ]; then
        n=$((n + 1)); [ "$n" -le 10 ] && say "    ${C_RED}●${C_RESET} [${F_ID[$j]}] ${F_TITLE[$j]}"
      fi
    done
    [ "$HIGH_N" -gt 10 ] && say "    ... 其余 $((HIGH_N - 10)) 项见报告"
  fi
  if [ "$IS_ROOT" -eq 0 ]; then
    say ""
    say "  ${C_YEL}[注意] 当前以非 root 身份运行，/etc/shadow、日志、防火墙等检查受限，建议使用 root 重新执行以获得完整结果。${C_RESET}"
  fi
  say ""
  say "  ${C_GRN}${C_BOLD}报告文件：${C_RESET}${REPORT_HTML}"
  say "  文字摘要：${REPORT_TXT}"
  say "  机器可读：${REPORT_JSON}"
  say "  原始证据：${RAW_DIR}/"
  say "${C_BOLD}======================================================================${C_RESET}"
  say ""
}
# ============================== 报告生成：HTML / TXT / JSON ==============================
json_esc() {
  awk 'BEGIN{first=1} {
    gsub(/\\/, "\\\\"); gsub(/"/, "\\\""); gsub(/\t/, "\\t"); gsub(/\r/, "");
    if (!first) printf "\\n";
    printf "%s", $0; first=0
  }'
}

level_badge() {
  case "$1" in
    HIGH)   printf '<span class="badge b-high">高危</span>' ;;
    MEDIUM) printf '<span class="badge b-med">中危</span>' ;;
    LOW)    printf '<span class="badge b-low">低危</span>' ;;
    *)      printf '<span class="badge b-info">提示</span>' ;;
  esac
}

risk_info() { # 设置 RISK_TEXT / RISK_CLS / RISK_DESC
  if [ "$HIGH_N" -gt 0 ]; then
    RISK_TEXT="高危"; RISK_CLS="high"
    RISK_DESC="主机存在高危风险项，高度疑似已被入侵或存在严重安全缺陷，请立即按“高危发现”逐项核实与处置。"
  elif [ "$MED_N" -gt 0 ]; then
    RISK_TEXT="中危"; RISK_CLS="med"
    RISK_DESC="主机存在可疑迹象或中危风险项，建议尽快人工复核并完成处置，防止风险扩大。"
  elif [ "$LOW_N" -gt 0 ]; then
    RISK_TEXT="低危"; RISK_CLS="low"
    RISK_DESC="未发现明确入侵迹象，但存在低危安全配置风险，建议按处置建议加固。"
  else
    RISK_TEXT="未见明显风险"; RISK_CLS="safe"
    RISK_DESC="本次排查未发现明显异常项，建议保持日常监测并定期复测。"
  fi
}

generate_reports() {
  risk_info
  build_html
  build_txt
  build_json
}

build_html() {
  local e_host e_ip e_os e_kernel e_arch e_boot e_uptime e_user e_container e_mode
  local e_time e_end e_report_no e_dur e_total e_exec e_skip
  e_host="$(printf '%s' "$HOST_RAW" | esc_html)"
  e_ip="$(printf '%s' "$INFO_IP" | esc_html)"
  e_os="$(printf '%s' "$INFO_OS" | esc_html)"
  e_kernel="$(printf '%s' "$INFO_KERNEL" | esc_html)"
  e_arch="$(printf '%s' "$INFO_ARCH" | esc_html)"
  e_boot="$(printf '%s' "$INFO_BOOT" | esc_html)"
  e_uptime="$(printf '%s' "$INFO_UPTIME" | esc_html)"
  e_user="$(id -un 2>/dev/null | esc_html)"
  e_container="$(printf '%s' "$INFO_CONTAINER" | esc_html)"
  e_mode="$(printf '%s' "$MODE" | esc_html)"
  e_time="$(printf '%s' "$RUN_HUMAN" | esc_html)"
  e_end="$(date '+%Y-%m-%d %H:%M:%S')"
  e_report_no="$(printf '%s' "$REPORT_NO" | esc_html)"
  e_dur="$((T_END - T_START))"
  e_total="$((CHK_OK_N + CHK_SKIP_N))"
  e_exec="$CHK_OK_N"
  e_skip="$CHK_SKIP_N"

  {
    cat <<'HTML_HEAD'
<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>蓝队主机深度入侵检测报告</title>
<style>
:root{
  --bg:#eef2f7; --card:#ffffff; --ink:#1b2735; --muted:#66788c; --line:#dfe6ee;
  --brand:#0d3b66; --brand2:#1b5f9e;
  --high:#c62828; --high-bg:#fdecec; --high-line:#f2b3b3;
  --med:#b85c00; --med-bg:#fff4e2; --med-line:#f4cf94;
  --low:#1565c0; --low-bg:#e9f2fd; --low-line:#b3d0f2;
  --info:#546e7a; --info-bg:#eef2f5; --info-line:#cfd8dc;
}
*{box-sizing:border-box}
html,body{margin:0;padding:0}
body{background:var(--bg);color:var(--ink);font-family:"Microsoft YaHei","PingFang SC","Noto Sans CJK SC","Source Han Sans SC",-apple-system,"Segoe UI",Roboto,"Helvetica Neue",Arial,sans-serif;font-size:14px;line-height:1.65}
.wrap{max-width:1140px;margin:0 auto;padding:0 22px}
.topbar{background:linear-gradient(135deg,#08233f 0%,#0f3b66 55%,#1a5b99 100%);color:#fff;padding:34px 0 30px;position:relative;overflow:hidden}
.topbar:after{content:"";position:absolute;right:-120px;top:-120px;width:360px;height:360px;border-radius:50%;background:rgba(255,255,255,.06)}
.brand{font-size:12px;letter-spacing:2.5px;opacity:.82;text-transform:uppercase}
.topbar h1{margin:10px 0 4px;font-size:28px;font-weight:700;letter-spacing:1px}
.topbar .sub{font-size:12px;opacity:.68;letter-spacing:.6px}
.topbar .tag{display:inline-block;margin-left:10px;padding:1px 10px;border:1px solid rgba(255,255,255,.45);border-radius:999px;font-size:11px;vertical-align:middle;letter-spacing:1px}
main{padding:22px 0 40px}
.card{background:var(--card);border:1px solid var(--line);border-radius:12px;box-shadow:0 2px 10px rgba(16,38,62,.05)}
.meta{margin-top:0;padding:18px 22px}
.meta-grid{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:12px 22px}
.meta-item .k{display:block;font-size:12px;color:var(--muted);margin-bottom:2px}
.meta-item .v{display:block;font-size:14px;font-weight:600;word-break:break-all}
.meta-item.wide{grid-column:span 2}
.verdict{margin-top:18px;border-radius:14px;padding:22px 24px;display:flex;gap:24px;align-items:stretch;flex-wrap:wrap;border:1px solid var(--line);background:var(--card)}
.verdict.high{background:linear-gradient(135deg,#fff8f8,#fde9e9);border-color:var(--high-line)}
.verdict.med{background:linear-gradient(135deg,#fffaf3,#ffeeda);border-color:var(--med-line)}
.verdict.low{background:linear-gradient(135deg,#f6faff,#e4eefb);border-color:var(--low-line)}
.verdict.safe{background:linear-gradient(135deg,#f5fbf7,#e3f3e9);border-color:#b5dcc5}
.verdict-left{flex:1 1 420px;min-width:280px}
.vlabel{font-size:12px;color:var(--muted);letter-spacing:1px}
.vlevel{font-size:40px;font-weight:800;letter-spacing:2px;line-height:1.25;margin:2px 0 4px}
.verdict.high .vlevel{color:var(--high)}
.verdict.med .vlevel{color:var(--med)}
.verdict.low .vlevel{color:var(--low)}
.verdict.safe .vlevel{color:#1e7d4f}
.vdesc{font-size:14px;color:#33475c;max-width:640px}
.stats{display:grid;grid-template-columns:repeat(4,1fr);gap:10px;flex:1 1 380px;align-content:center}
.stat{border-radius:10px;padding:12px 8px;text-align:center;background:rgba(255,255,255,.72);border:1px solid rgba(0,0,0,.05)}
.stat .n{font-size:28px;font-weight:800;line-height:1.2}
.stat .t{font-size:12px;color:var(--muted)}
.stat.h .n{color:var(--high)} .stat.m .n{color:var(--med)} .stat.l .n{color:var(--low)} .stat.i .n{color:var(--info)}
.notice{margin-top:14px;padding:12px 16px;border-radius:10px;font-size:13px;background:#fff8e1;border:1px solid #ffe08a;color:#6d4c00}
.notice b{font-weight:700}
h2.sec{font-size:19px;margin:32px 0 12px;padding-left:12px;border-left:4px solid var(--brand2);line-height:1.3}
h2.sec .en{font-size:12px;color:var(--muted);font-weight:400;margin-left:8px;letter-spacing:.5px}
.overview{padding:6px 0 2px;overflow-x:auto}
.tbl{width:100%;border-collapse:collapse;font-size:13px}
.tbl th{background:#eef3f9;color:#2c4057;text-align:left;font-weight:600;padding:9px 12px;border-bottom:1px solid var(--line);white-space:nowrap}
.tbl td{padding:8px 12px;border-bottom:1px solid #edf1f6;vertical-align:top}
.tbl tr:last-child td{border-bottom:none}
.tbl tr:hover td{background:#f8fbff}
.tbl .mono{font-family:Consolas,"SFMono-Regular",Menlo,"Courier New",monospace;font-size:12px;word-break:break-all;white-space:normal}
.tbl a{color:var(--brand2);text-decoration:none;font-weight:600}
.tbl a:hover{text-decoration:underline}
.empty-ok{padding:18px 20px;color:#1e7d4f;background:#f3fbf6;border:1px solid #c6e6d2;border-radius:10px;font-size:13.5px}
.filterbar{display:flex;flex-wrap:wrap;gap:10px;align-items:center;margin:22px 0 4px;padding:12px 16px;background:var(--card);border:1px solid var(--line);border-radius:12px}
.filterbar .fl{font-size:12.5px;color:var(--muted);margin-right:2px}
.fbtn{border:1px solid var(--line);background:#fff;color:#3b4f66;border-radius:999px;padding:5px 16px;font-size:13px;cursor:pointer;transition:.15s}
.fbtn:hover{border-color:#9db7d3}
.fbtn.active{background:var(--brand);border-color:var(--brand);color:#fff;font-weight:600}
.fbtn[data-sev="HIGH"].active{background:var(--high);border-color:var(--high)}
.fbtn[data-sev="MEDIUM"].active{background:var(--med);border-color:var(--med)}
.fbtn[data-sev="LOW"].active{background:var(--low);border-color:var(--low)}
.fbtn[data-sev="INFO"].active{background:var(--info);border-color:var(--info)}
.filterbar input{flex:1 1 200px;min-width:180px;padding:6px 12px;border:1px solid var(--line);border-radius:999px;font-size:13px;outline:none}
.filterbar input:focus{border-color:var(--brand2);box-shadow:0 0 0 2px rgba(27,95,158,.12)}
.module{margin-top:20px;background:var(--card);border:1px solid var(--line);border-radius:14px;box-shadow:0 2px 10px rgba(16,38,62,.05);overflow:hidden}
.module-head{display:flex;align-items:center;gap:12px;flex-wrap:wrap;padding:14px 18px;background:linear-gradient(90deg,#f3f7fb,#fbfdff);border-bottom:1px solid var(--line)}
.mod-chip{display:inline-flex;align-items:center;justify-content:center;min-width:44px;height:30px;padding:0 8px;border-radius:7px;background:var(--brand);color:#fff;font-weight:700;font-size:13px;letter-spacing:1px;font-family:Consolas,monospace}
.module-head h3{margin:0;font-size:16.5px;font-weight:700}
.mod-sub{font-size:12px;color:var(--muted);flex:1 1 240px}
.mod-badges{display:flex;gap:6px;flex-wrap:wrap}
.mini{font-size:12px;padding:1px 9px;border-radius:999px;font-weight:600;white-space:nowrap}
.mini.h{background:var(--high-bg);color:var(--high)}
.mini.m{background:var(--med-bg);color:var(--med)}
.mini.l{background:var(--low-bg);color:var(--low)}
.mini.i{background:var(--info-bg);color:var(--info)}
.mod-body{padding:4px 14px 14px}
.finding{border:1px solid var(--line);border-left-width:4px;border-radius:10px;margin-top:12px;background:#fff;overflow:hidden}
.finding.sev-HIGH{border-left-color:var(--high)}
.finding.sev-MEDIUM{border-left-color:var(--med)}
.finding.sev-LOW{border-left-color:var(--low)}
.finding.sev-INFO{border-left-color:#90a4ae}
.f-head{display:flex;align-items:center;gap:10px;flex-wrap:wrap;padding:10px 14px;background:#fafcfe;border-bottom:1px solid #edf1f6}
.badge{font-size:12px;font-weight:700;padding:2px 10px;border-radius:6px;white-space:nowrap}
.b-high{background:var(--high);color:#fff}
.b-med{background:#e06c00;color:#fff}
.b-low{background:var(--low);color:#fff}
.b-info{background:#78909c;color:#fff}
.f-id{font-family:Consolas,monospace;font-size:12.5px;color:var(--muted);font-weight:600}
.f-title{font-size:14.5px;font-weight:700;color:#1e2f42;flex:1 1 300px}
.f-body{padding:10px 14px 14px}
.f-label{font-size:12px;color:var(--muted);font-weight:600;letter-spacing:.5px;margin-bottom:4px}
.finding pre{margin:0 0 10px;padding:12px 14px;background:#0e1a29;color:#d6e2ee;border-radius:8px;font-family:Consolas,"SFMono-Regular",Menlo,"Courier New",monospace;font-size:12.5px;line-height:1.6;white-space:pre-wrap;word-break:break-all;max-height:360px;overflow:auto}
.advice{background:#f4f8fc;border:1px solid #dbe7f3;border-radius:8px;padding:10px 14px}
.advice .f-label{color:#1a5a96}
.advice p{margin:0;font-size:13.5px;color:#2b3e52}
.mod-empty{padding:16px 6px 8px;color:#1e7d4f;font-size:13.5px}
.mod-empty-filter{padding:14px 6px 8px;color:var(--muted);font-size:13px}
.tbl-wrap{background:var(--card);border:1px solid var(--line);border-radius:12px;overflow:hidden;box-shadow:0 2px 10px rgba(16,38,62,.05)}
.chead{padding:14px 18px 0;font-size:13px;color:var(--muted)}
.chip{display:inline-block;font-size:12px;padding:1px 9px;border-radius:999px;font-weight:600;white-space:nowrap}
.chip.ok{background:#e8f6ee;color:#1e7d4f}
.chip.skip{background:#eceff1;color:#607d8b}
.sec-note{font-size:12.5px;color:var(--muted);margin:6px 0 10px}
.guide{padding:18px 22px}
.guide h4{margin:16px 0 8px;font-size:15px}
.guide h4:first-child{margin-top:0}
.guide ol{margin:6px 0 0;padding-left:22px}
.guide li{margin-bottom:6px}
.guide p{margin:6px 0}
footer{padding:26px 0 40px;text-align:center;color:var(--muted);font-size:12px;line-height:1.9}
@media (max-width:860px){
  .meta-grid{grid-template-columns:repeat(2,minmax(0,1fr))}
  .stats{grid-template-columns:repeat(4,1fr)}
  .topbar h1{font-size:22px}
  .vlevel{font-size:32px}
}
@media (max-width:520px){
  .meta-grid{grid-template-columns:1fr}
  .stats{grid-template-columns:repeat(2,1fr)}
}
@media print{
  body{background:#fff}
  .topbar{padding:18px 0}
  .filterbar{display:none}
  .card,.module,.tbl-wrap,.finding{box-shadow:none}
  .finding{break-inside:avoid;page-break-inside:avoid}
  .module{break-inside:auto}
  .finding pre{max-height:none}
}
</style>
</head>
<body>
<header class="topbar">
  <div class="wrap">
    <div class="brand">BLUEHUNT · 蓝队主机深度入侵检测<span class="tag">攻防演习 · 蓝队自查</span></div>
    <h1>主机深度入侵检测报告</h1>
    <div class="sub">Host Deep Intrusion Detection Report &nbsp;|&nbsp; 只读采集 · 自动研判 · 证据可追溯</div>
  </div>
</header>
<main class="wrap">
HTML_HEAD

    printf '  <section class="card meta">\n    <div class="meta-grid">\n'
    printf '      <div class="meta-item"><span class="k">报告编号</span><span class="v">%s</span></div>\n' "$e_report_no"
    printf '      <div class="meta-item"><span class="k">目标主机</span><span class="v">%s</span></div>\n' "$e_host"
    printf '      <div class="meta-item"><span class="k">主机 IP</span><span class="v">%s</span></div>\n' "$e_ip"
    printf '      <div class="meta-item"><span class="k">执行用户</span><span class="v">%s %s</span></div>\n' "$e_user" "$([ "$IS_ROOT" -eq 1 ] && printf '(root)' || printf '(非 root)')"
    printf '      <div class="meta-item wide"><span class="k">操作系统</span><span class="v">%s</span></div>\n' "$e_os"
    printf '      <div class="meta-item"><span class="k">内核版本</span><span class="v">%s (%s)</span></div>\n' "$e_kernel" "$e_arch"
    printf '      <div class="meta-item"><span class="k">运行环境</span><span class="v">%s</span></div>\n' "$e_container"
    printf '      <div class="meta-item"><span class="k">系统启动时间</span><span class="v">%s</span></div>\n' "$e_boot"
    printf '      <div class="meta-item"><span class="k">排查模式</span><span class="v">%s</span></div>\n' "$e_mode"
    printf '      <div class="meta-item"><span class="k">排查时间</span><span class="v">%s</span></div>\n' "$e_time"
    printf '      <div class="meta-item"><span class="k">排查耗时</span><span class="v">%s 秒</span></div>\n' "$e_dur"
    printf '      <div class="meta-item"><span class="k">工具版本</span><span class="v">BlueHunt v%s</span></div>\n' "$BH_VER"
    printf '    </div>\n  </section>\n\n'

    # 结论横幅
    printf '  <section class="verdict %s">\n' "$RISK_CLS"
    printf '    <div class="verdict-left">\n      <div class="vlabel">综合风险等级</div>\n      <div class="vlevel">%s</div>\n      <div class="vdesc">%s</div>\n    </div>\n' "$RISK_TEXT" "$RISK_DESC"
    printf '    <div class="stats">\n'
    printf '      <div class="stat h"><div class="n">%s</div><div class="t">高危</div></div>\n' "$HIGH_N"
    printf '      <div class="stat m"><div class="n">%s</div><div class="t">中危</div></div>\n' "$MED_N"
    printf '      <div class="stat l"><div class="n">%s</div><div class="t">低危</div></div>\n' "$LOW_N"
    printf '      <div class="stat i"><div class="n">%s</div><div class="t">提示</div></div>\n' "$INFO_N"
    printf '    </div>\n  </section>\n'
    printf '  <div class="sec-note">共执行排查检查项 %s 项（已执行 %s 项，跳过 %s 项），具体命令与结果见“已执行的排查命令清单”。</div>\n' "$e_total" "$e_exec" "$e_skip"

    if [ "$IS_ROOT" -eq 0 ]; then
      printf '  <div class="notice"><b>权限提示：</b>本次以非 root 身份运行，/etc/shadow、其他用户进程信息、防火墙规则、认证日志等检查项可能无法读取或不完整，建议使用 root 身份重新执行以获得完整排查结果。</div>\n'
    fi
    if [ "$IS_CONTAINER" -eq 1 ]; then
      printf '  <div class="notice"><b>环境提示：</b>检测到当前为容器环境，进程、内核模块、系统文件等为容器命名空间视角，宿主机层面的排查请在宿主机执行。</div>\n'
    fi

    # 重点发现速览
    printf '\n  <h2 class="sec" id="sec-overview">一、重点发现速览<span class="en">Key Findings</span></h2>\n'
    local hm_n=0 i
    for i in "${!F_LEVEL[@]}"; do
      case "${F_LEVEL[$i]}" in HIGH|MEDIUM) hm_n=$((hm_n + 1)) ;; esac
    done
    if [ "$hm_n" -eq 0 ]; then
      printf '  <div class="empty-ok">未发现高危 / 中危风险项。低危与提示项详见下方各模块详情。</div>\n'
    else
      printf '  <div class="tbl-wrap overview"><table class="tbl">\n    <thead><tr><th style="width:92px">编号</th><th style="width:72px">等级</th><th style="width:180px">所属模块</th><th>发现项</th></tr></thead>\n    <tbody>\n'
      local lv mod_i
      for lv in HIGH MEDIUM; do
        for i in "${!F_LEVEL[@]}"; do
          [ "${F_LEVEL[$i]}" = "$lv" ] || continue
          mod_i=0
          local mname="${F_MODULE[$i]}"
          case "${F_MODULE[$i]}" in SYS) mname="系统基础信息";; ACC) mname="账号与认证安全";; PRO) mname="进程与内核";; NET) mname="网络连接与端口";; PER) mname="持久化与自启动";; FILE) mname="文件系统与 Webshell";; RTK) mname="Rootkit 与后门痕迹";; LOG) mname="日志与命令历史";; BAS) mname="安全基线配置";; esac
          printf '      <tr><td><a href="#f-%s">%s</a></td><td>%s</td><td>%s</td><td><a href="#f-%s" style="color:#1e2f42;text-decoration:none">%s</a></td></tr>\n' \
            "${F_ID[$i]}" "${F_ID[$i]}" "$(level_badge "$lv")" "$mname" "${F_ID[$i]}" "$(printf '%s' "${F_TITLE[$i]}" | esc_html)"
        done
      done
      printf '    </tbody>\n  </table></div>\n'
    fi

    # 筛选栏
    cat <<'HTML_FILTER'
  <h2 class="sec" id="sec-findings">二、风险发现与证据详情<span class="en">Findings &amp; Evidence</span></h2>
  <div class="filterbar">
    <span class="fl">等级筛选</span>
    <button class="fbtn active" data-sev="ALL" type="button">全部</button>
    <button class="fbtn" data-sev="HIGH" type="button">高危</button>
    <button class="fbtn" data-sev="MEDIUM" type="button">中危</button>
    <button class="fbtn" data-sev="LOW" type="button">低危</button>
    <button class="fbtn" data-sev="INFO" type="button">提示</button>
    <input id="kw" type="search" placeholder="输入关键字过滤发现项（编号 / 标题 / 证据内容）">
  </div>
HTML_FILTER

    # 按模块输出发现
    local lv_order=(HIGH MEDIUM LOW INFO) idx j cnt_h cnt_m cnt_l cnt_i mod_id mod_name mod_desc total_mod
    for idx in "${!MOD_IDS[@]}"; do
      mod_id="${MOD_IDS[$idx]}"; mod_name="${MOD_NAMES[$idx]}"; mod_desc="${MOD_DESCS[$idx]}"
      cnt_h=0; cnt_m=0; cnt_l=0; cnt_i=0; total_mod=0
      for j in "${!F_MODULE[@]}"; do
        [ "${F_MODULE[$j]}" = "$mod_id" ] || continue
        total_mod=$((total_mod + 1))
        case "${F_LEVEL[$j]}" in HIGH) cnt_h=$((cnt_h + 1));; MEDIUM) cnt_m=$((cnt_m + 1));; LOW) cnt_l=$((cnt_l + 1));; *) cnt_i=$((cnt_i + 1));; esac
      done
      printf '\n  <section class="module" data-mod="%s">\n' "$mod_id"
      printf '    <div class="module-head">\n      <span class="mod-chip">%s</span>\n      <h3>%s</h3>\n      <span class="mod-sub">%s</span>\n      <span class="mod-badges">' "$mod_id" "$mod_name" "$mod_desc"
      [ "$cnt_h" -gt 0 ] && printf '<span class="mini h">高危 %s</span>' "$cnt_h"
      [ "$cnt_m" -gt 0 ] && printf '<span class="mini m">中危 %s</span>' "$cnt_m"
      [ "$cnt_l" -gt 0 ] && printf '<span class="mini l">低危 %s</span>' "$cnt_l"
      [ "$cnt_i" -gt 0 ] && printf '<span class="mini i">提示 %s</span>' "$cnt_i"
      [ "$total_mod" -eq 0 ] && printf '<span class="mini i">未发现异常</span>'
      printf '</span>\n    </div>\n    <div class="mod-body">\n'
      if [ "$total_mod" -eq 0 ]; then
        printf '      <div class="mod-empty">本模块未发现风险项。</div>\n'
      else
        for lv in "${lv_order[@]}"; do
          for j in "${!F_MODULE[@]}"; do
            [ "${F_MODULE[$j]}" = "$mod_id" ] || continue
            [ "${F_LEVEL[$j]}" = "$lv" ] || continue
            printf '      <article class="finding sev-%s" id="f-%s" data-sev="%s">\n' "${F_LEVEL[$j]}" "${F_ID[$j]}" "${F_LEVEL[$j]}"
            printf '        <div class="f-head">%s<span class="f-id">%s</span><span class="f-title">%s</span></div>\n' "$(level_badge "${F_LEVEL[$j]}")" "${F_ID[$j]}" "$(printf '%s' "${F_TITLE[$j]}" | esc_html)"
            printf '        <div class="f-body">\n          <div class="f-label">%s</div>\n          <pre>%s</pre>\n' "$([ "${F_LEVEL[$j]}" = "INFO" ] && printf '说明与证据' || printf '证据')" "$(printf '%s' "${F_DETAIL[$j]}" | esc_html)"
            printf '          <div class="advice"><div class="f-label">处置建议</div><p>%s</p></div>\n        </div>\n      </article>\n' "$(printf '%s' "${F_ADVICE[$j]}" | esc_html)"
          done
        done
        printf '      <div class="mod-empty-filter" style="display:none">当前筛选条件下本模块无匹配项。</div>\n'
      fi
      printf '    </div>\n  </section>\n'
    done

    # 检查项清单
    printf '\n  <h2 class="sec" id="sec-checks">三、已执行的排查命令清单<span class="en">Executed Checks &amp; Commands</span></h2>\n'
    printf '  <div class="tbl-wrap">\n    <div class="chead">共 %s 项检查：<span class="chip ok">已执行 %s</span> <span class="chip skip">跳过 %s</span>　（命令中特征正则较长时以说明性文字表示，完整命令记录见 commands.log）</div>\n' "$e_total" "$e_exec" "$e_skip"
    printf '    <table class="tbl">\n      <thead><tr><th style="width:78px">编号</th><th style="width:52px">模块</th><th style="width:250px">检查项</th><th>执行命令 / 判定方式</th><th style="width:110px">状态</th></tr></thead>\n      <tbody>\n'
    for i in "${!CHK_ID[@]}"; do
      local st_cls="ok"
      case "${CHK_STATUS[$i]}" in 已执行) st_cls="ok";; *) st_cls="skip";; esac
      printf '        <tr><td class="mono">%s</td><td class="mono">%s</td><td>%s</td><td class="mono">%s</td><td><span class="chip %s">%s</span></td></tr>\n' \
        "$(printf '%s' "${CHK_ID[$i]}" | esc_html)" "$(printf '%s' "${CHK_MOD[$i]}" | esc_html)" "$(printf '%s' "${CHK_NAME[$i]}" | esc_html)" "$(printf '%s' "${CHK_CMD[$i]}" | esc_html)" "$st_cls" "$(printf '%s' "${CHK_STATUS[$i]}" | esc_html)"
    done
    printf '      </tbody>\n    </table>\n  </div>\n'

    # 原始证据索引
    printf '\n  <h2 class="sec" id="sec-evidence">四、原始证据索引<span class="en">Evidence Files</span></h2>\n'
    printf '  <div class="tbl-wrap">\n    <div class="chead">以下文件保存在报告同目录的 <b>evidence/</b> 子目录中，为各检查项原始命令输出（只读采集，未做修改）。</div>\n'
    printf '    <table class="tbl">\n      <thead><tr><th style="width:230px">证据文件</th><th style="width:90px">大小</th><th>内容说明（采集命令）</th></tr></thead>\n      <tbody>\n'
    local ef firstline sz
    while IFS= read -r ef; do
      [ -f "$ef" ] || continue
      firstline="$(head -n 1 "$ef" 2>/dev/null | grep '^# CMD:' | sed 's/^# CMD:[[:space:]]*//')"
      [ -z "$firstline" ] && firstline="（汇总类证据输出）"
      sz="$(du -h "$ef" 2>/dev/null | awk '{print $1}')"
      printf '        <tr><td class="mono">%s</td><td class="mono">%s</td><td class="mono">%s</td></tr>\n' "$(basename "$ef" | esc_html)" "${sz:-?}" "$(printf '%s' "$firstline" | cut -c1-220 | esc_html)"
    done < <(find "$RAW_DIR" -maxdepth 1 -type f 2>/dev/null | sort)
    printf '      </tbody>\n    </table>\n  </div>\n'

    # 等级说明与处置流程
    cat <<'HTML_GUIDE'
  <h2 class="sec" id="sec-guide">五、风险等级说明与处置流程<span class="en">Guidance</span></h2>
  <div class="card guide">
    <h4>风险等级定义</h4>
    <table class="tbl">
      <thead><tr><th style="width:90px">等级</th><th style="width:300px">含义</th><th>建议动作</th></tr></thead>
      <tbody>
        <tr><td><span class="badge b-high">高危</span></td><td>高度疑似已被入侵，或存在可被直接利用的严重缺陷（如 Webshell、后门账号、可疑驻留进程）。</td><td>立即逐项核实，保留证据，必要时隔离主机/断网；按应急响应流程处置并上报。</td></tr>
        <tr><td><span class="badge b-med">中危</span></td><td>存在可疑迹象或不安全配置，需人工确认是否为攻击行为（如近期变更的启动项、公钥、可疑外联）。</td><td>尽快（当日）人工复核，确认后修复或清除；无法确认时升级研判。</td></tr>
        <tr><td><span class="badge b-low">低危</span></td><td>未直接导致入侵的安全加固项或信息暴露（如弱配置、登录失败记录、基线缺失）。</td><td>纳入加固计划，在业务窗口期整改。</td></tr>
        <tr><td><span class="badge b-info">提示</span></td><td>客观信息与排查线索（如账号清单、监听端口、成功登录统计、Webshell 扫描未命中）。</td><td>知悉并留存，用于后续比对与溯源。</td></tr>
      </tbody>
    </table>
    <h4>高危项标准处置流程</h4>
    <ol>
      <li><b>确认与止损：</b>核实发现项真实性（进程、文件、账号、网络连接是否相互印证）；确认遭受攻击后，按授权对主机进行网络隔离（勿直接关机，避免内存证据丢失）。</li>
      <li><b>固定证据：</b>保留本报告与 evidence 目录；对可疑进程执行 <code>cp /proc/&lt;PID&gt;/exe</code>、记录 <code>ps -ef</code>、<code>ss -antp</code>、内存镜像等；可疑文件计算 SHA256 并备份。</li>
      <li><b>清除与恢复：</b>终止恶意进程、删除 Webshell 与恶意文件、删除异常账号与公钥、清理恶意计划任务/服务/启动项；修补被利用的漏洞（如 Web 漏洞、弱口令、未授权访问）。</li>
      <li><b>加固与复测：</b>修改相关口令（含复用口令）、收敛防火墙与暴露面、关闭不必要端口与服务；使用本工具重新排查确认无残留。</li>
      <li><b>上报与总结：</b>按演习/应急要求上报时间线、影响范围、处置过程与整改措施，并将样本与 IOC 提交情报分析。</li>
    </ol>
    <h4>使用声明</h4>
    <p>本报告由蓝队主机深度入侵检测工具（BlueHunt）在目标主机本地只读采集后自动生成，未对系统做任何修改。工具基于特征与规则研判，可能存在误报或漏报（例如内存马、内核级 Rootkit、加密流量等场景），报告结论仅供参考，请结合业务实际情况与人工分析综合判定。</p>
  </div>
</main>
<footer>
  <div class="wrap">
    蓝队主机深度入侵检测工具 · BlueHunt v__BH_VER__　|　报告编号：__REPORT_NO__　|　生成时间：__END_TIME__<br>
    Host Deep Intrusion Detection Report · Generated automatically · Read-only collection
  </div>
</footer>
<script>
(function(){
  var sev = 'ALL', kw = '';
  var btns = document.querySelectorAll('.fbtn');
  var cards = document.querySelectorAll('.finding');
  var mods = document.querySelectorAll('.module');
  function apply(){
    cards.forEach(function(c){
      var s = c.getAttribute('data-sev');
      var okSev = (sev === 'ALL' || s === sev);
      var okKw = (!kw || c.textContent.toLowerCase().indexOf(kw) > -1);
      c.style.display = (okSev && okKw) ? '' : 'none';
    });
    mods.forEach(function(m){
      var all = m.querySelectorAll('.finding');
      if (!all.length) return;
      var vis = 0;
      all.forEach(function(c){ if (c.style.display !== 'none') vis++; });
      var tip = m.querySelector('.mod-empty-filter');
      if (tip) tip.style.display = vis ? 'none' : '';
    });
  }
  btns.forEach(function(b){
    b.addEventListener('click', function(){
      sev = b.getAttribute('data-sev');
      btns.forEach(function(x){ x.classList.toggle('active', x === b); });
      apply();
    });
  });
  var inp = document.getElementById('kw');
  if (inp) inp.addEventListener('input', function(){ kw = inp.value.trim().toLowerCase(); apply(); });
})();
</script>
</body>
</html>
HTML_GUIDE
  } > "$REPORT_HTML"

  # 替换页脚占位符
  local esc_no esc_end
  esc_no="$(printf '%s' "$REPORT_NO" | esc_html)"
  esc_end="$(printf '%s' "$(date '+%Y-%m-%d %H:%M:%S')" | esc_html)"
  sed -i -e "s/__BH_VER__/${BH_VER}/g" -e "s/__REPORT_NO__/${esc_no}/g" -e "s/__END_TIME__/${esc_end}/g" "$REPORT_HTML" 2>/dev/null
}

build_txt() {
  local dur=$((T_END - T_START)) i lv line
  {
    echo "================================================================"
    echo "  ${BH_NAME} —— 排查报告（文字摘要）"
    echo "================================================================"
    echo "报告编号：${REPORT_NO}"
    echo "目标主机：${HOST_RAW} (${INFO_IP})"
    echo "操作系统：${INFO_OS}"
    echo "内核版本：${INFO_KERNEL} (${INFO_ARCH})"
    echo "运行环境：${INFO_CONTAINER}"
    echo "排查时间：${RUN_HUMAN}    耗时：${dur} 秒"
    echo "排查模式：${MODE}    执行用户：$(id -un 2>/dev/null)$([ "$IS_ROOT" -eq 1 ] || echo '（非 root，部分检查受限）')"
    echo "----------------------------------------------------------------"
    echo "【综合风险等级】${RISK_TEXT}"
    echo "${RISK_DESC}"
    echo "发现统计：高危 ${HIGH_N} | 中危 ${MED_N} | 低危 ${LOW_N} | 提示 ${INFO_N}"
    echo "检查项  ：共 $((CHK_OK_N + CHK_SKIP_N)) 项（已执行 ${CHK_OK_N}，跳过 ${CHK_SKIP_N}）"
    echo "----------------------------------------------------------------"
    echo ""
    echo "■ 风险发现明细"
    echo ""
    if [ "${#F_LEVEL[@]}" -eq 0 ]; then
      echo "  未发现风险项。"
    fi
    for lv in HIGH MEDIUM LOW INFO; do
      local first=1
      for i in "${!F_LEVEL[@]}"; do
        [ "${F_LEVEL[$i]}" = "$lv" ] || continue
        if [ "$first" -eq 1 ]; then
          echo "── ${lv} / $(level_cn "$lv") ──"
          first=0
        fi
        echo "[$(level_cn "$lv")] ${F_ID[$i]}  ${F_TITLE[$i]}"
        if [ "$lv" != "INFO" ]; then
          echo "  证据:"
          printf '%s\n' "${F_DETAIL[$i]}" | head -n 6 | cut -c1-220 | sed 's/^/    /'
          echo "  建议: ${F_ADVICE[$i]}"
        else
          printf '%s\n' "${F_DETAIL[$i]}" | head -n 3 | cut -c1-200 | sed 's/^/  说明: /'
        fi
        echo ""
      done
    done
    echo "----------------------------------------------------------------"
    echo "完整可视化报告：report.html"
    echo "机器可读结果  ：report.json"
    echo "原始证据目录  ：evidence/（各检查项原始命令输出）"
    echo "检查项与命令  ：commands.log（执行过的全部命令记录）"
    echo "----------------------------------------------------------------"
    echo "声明：本报告由工具自动生成，仅基于主机本地只读采集结果，可能存在误报/漏报，请结合人工研判。"
    echo "================================================================"
  } > "$REPORT_TXT"
}

build_json() {
  local dur=$((T_END - T_START)) i first
  local risk_key="none"
  case "$RISK_CLS" in high) risk_key="high";; med) risk_key="medium";; low) risk_key="low";; esac
  {
    printf '{\n'
    printf '  "tool": {"name": "%s", "version": "%s"},\n' "$BH_EN" "$BH_VER"
    printf '  "report_id": "%s",\n' "$(printf '%s' "$REPORT_NO" | sed 's/"/\\"/g')"
    printf '  "host": {\n'
    printf '    "hostname": "%s",\n' "$(printf '%s' "$HOST_RAW" | json_esc)"
    printf '    "ip": "%s",\n' "$(printf '%s' "$INFO_IP" | json_esc)"
    printf '    "os": "%s",\n' "$(printf '%s' "$INFO_OS" | json_esc)"
    printf '    "kernel": "%s",\n' "$(printf '%s' "$INFO_KERNEL" | json_esc)"
    printf '    "arch": "%s",\n' "$(printf '%s' "$INFO_ARCH" | json_esc)"
    printf '    "is_container": %s,\n' "$([ "$IS_CONTAINER" -eq 1 ] && echo true || echo false)"
    printf '    "run_as": "%s",\n' "$(id -un 2>/dev/null | json_esc)"
    printf '    "is_root": %s\n' "$([ "$IS_ROOT" -eq 1 ] && echo true || echo false)"
    printf '  },\n'
    printf '  "start_time": "%s",\n' "$RUN_HUMAN"
    printf '  "end_time": "%s",\n' "$(date '+%Y-%m-%d %H:%M:%S')"
    printf '  "duration_seconds": %s,\n' "$dur"
    printf '  "mode": "%s",\n' "$MODE"
    printf '  "risk_level": "%s",\n' "$risk_key"
    printf '  "risk_level_cn": "%s",\n' "$RISK_TEXT"
    printf '  "summary": {"high": %s, "medium": %s, "low": %s, "info": %s, "checks_total": %s, "checks_executed": %s, "checks_skipped": %s},\n' \
      "$HIGH_N" "$MED_N" "$LOW_N" "$INFO_N" "$((CHK_OK_N + CHK_SKIP_N))" "$CHK_OK_N" "$CHK_SKIP_N"
    # findings
    printf '  "findings": [\n'
    first=1
    for i in "${!F_LEVEL[@]}"; do
      [ "$first" -eq 1 ] || printf ',\n'
      first=0
      printf '    {"id": "%s", "level": "%s", "level_cn": "%s", "module": "%s", "title": "%s", "evidence": "%s", "advice": "%s"}' \
        "${F_ID[$i]}" "${F_LEVEL[$i]}" "$(level_cn "${F_LEVEL[$i]}")" "${F_MODULE[$i]}" \
        "$(printf '%s' "${F_TITLE[$i]}" | json_esc)" "$(printf '%s' "${F_DETAIL[$i]}" | json_esc)" "$(printf '%s' "${F_ADVICE[$i]}" | json_esc)"
    done
    printf '\n  ],\n'
    # checks
    printf '  "checks": [\n'
    for i in "${!CHK_ID[@]}"; do
      [ "$i" -eq 0 ] || printf ',\n'
      printf '    {"id": "%s", "module": "%s", "name": "%s", "command": "%s", "status": "%s"}' \
        "${CHK_ID[$i]}" "${CHK_MOD[$i]}" "$(printf '%s' "${CHK_NAME[$i]}" | json_esc)" "$(printf '%s' "${CHK_CMD[$i]}" | json_esc)" "$(printf '%s' "${CHK_STATUS[$i]}" | json_esc)"
    done
    printf '\n  ],\n'
    printf '  "evidence_dir": "evidence"\n'
    printf '}\n'
  } > "$REPORT_JSON"
}

main "$@"

