#!/usr/bin/env bash
# runidbg-zygisk 真机一键辅助脚本：
# 自动兼容 Companion `output_dir` 与 APatch/Zygisk 回退路径 `/data/user/0/<pkg>/cache/runidbg/`，
# 支持清旧轨迹、热启停与单 Hook 热切换（start/stop/reset/probe/trace/enable/disable/cmd）、
# 二进制安全一键拉取 `.rtrace` 以及联动 `runidbg-cli triage`。
set -euo pipefail

ADB_ARGS=()
CONFIG_REMOTE="/data/adb/runidbg/config.json"

usage() {
  cat <<'EOF'
Usage:
  scripts/zygisk-trace.sh [-s <serial>] [-c <remote_config>] <command> [args...]

Commands:
  clean   [pkg]                   清理真机 output_dir 与 /data/user/0/<pkg>/cache/runidbg/ 下的旧 .rtrace
  start   [pkg]                   向 Root control_file 与 app cache control 同时写入 start（热开启录制）
  stop    [pkg]                   向 Root control_file 与 app cache control 同时写入 stop（热暂停录制）
  reset   [pkg]                   向 Root control_file 与 app cache control 同时写入 reset（清零命中与去重计数）
  probe   <hook_pat> [pkg]        运行期将匹配 Hook 切为轻量探针模式（通配请加引号: probe '*'）
  trace   <hook_pat> [pkg]        运行期将匹配 Hook 切回全量 .rtrace 录制（自动清零命中计数）
  enable  <hook_pat> [pkg]        运行期启用匹配 Hook（无需重启 App，如: enable '*'）
  disable <hook_pat> [pkg]        运行期停用匹配 Hook（无需重启 App）
  cmd     "<directive>" [pkg]     直接发送自定义多行控制指令（如: cmd "probe *\ntrace +0x1264b0\nstart"）
  pull    [pkg] [local_dir]       合并拉取 output_dir 与 app cache 下的全部 .rtrace（默认 ./traces_<pkg>）
  launch  [pkg]                   clean + force-stop + monkey 启动目标 App
  status  [pkg]                   查看真机配置、控制开关、进程 PID、latest_dir 与已落盘 .rtrace 列表
  triage  [pkg] [local_dir]       一键 pull 后自动执行 `runidbg-cli triage` 汇总

Options:
  -s <serial>                     指定 adb 设备序列号
  -c <remote_config_path>         指定真机 config.json 路径（默认 /data/adb/runidbg/config.json）
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    -s)
      if [[ $# -lt 2 || -z "$2" ]]; then
        echo "error: -s 需要指定设备序列号" >&2
        exit 1
      fi
      ADB_ARGS+=("-s" "$2")
      shift 2
      ;;
    -c)
      if [[ $# -lt 2 || -z "$2" ]]; then
        echo "error: -c 需要指定远程 config.json 路径" >&2
        exit 1
      fi
      CONFIG_REMOTE="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      break
      ;;
  esac
done

CMD="${1:-}"
if [[ -z "$CMD" ]]; then
  usage
  exit 1
fi
shift

adb_run() {
  if [[ ${#ADB_ARGS[@]} -gt 0 ]]; then
    adb "${ADB_ARGS[@]}" "$@"
  else
    adb "$@"
  fi
}

# POSIX 便携单引号转义（兼容 macOS Bash 3.2 与 GNU Bash 5.2，避免双引号内 `${var//\'/...}` 展开异常）
sh_sq_escape() {
  printf '%s' "$1" | sed "s/'/'\\\\''/g"
}

su_run() {
  local script="$1"
  local escaped
  escaped="$(sh_sq_escape "$script")"
  adb_run shell "su -c '${escaped}'" | tr -d '\r'
}

read_cfg_field() {
  local key="$1"
  local raw
  raw="$(su_run "cat \"$CONFIG_REMOTE\" 2>/dev/null" || true)"
  if [[ -z "$raw" ]]; then
    return 0
  fi
  if command -v python3 >/dev/null 2>&1; then
    printf '%s' "$raw" | python3 -c 'import json,sys
try:
    v = json.load(sys.stdin).get(sys.argv[1], "")
    if isinstance(v, str):
        sys.stdout.write(v)
except Exception:
    pass' "$key"
  else
    printf '%s' "$raw" | grep -oE "\"${key}\"[[:space:]]*:[[:space:]]*\"[^\"]*\"" | head -n1 | sed -E 's/^[^:]*:[[:space:]]*"([^"]*)"$/\1/'
  fi
}

resolve_pkg() {
  local arg="${1:-}"
  if [[ -n "$arg" ]]; then
    printf '%s' "$arg"
    return
  fi
  local pkg
  pkg="$(read_cfg_field "package_name")"
  if [[ -z "$pkg" ]]; then
    echo "error: 未指定包名且无法从 $CONFIG_REMOTE 读取 package_name" >&2
    exit 1
  fi
  printf '%s' "$pkg"
}

resolve_output_dir() {
  local dir
  dir="$(read_cfg_field "output_dir")"
  if [[ -z "$dir" ]]; then
    dir="/data/local/tmp/runidbg"
  fi
  printf '%s' "$dir"
}

resolve_control_file() {
  local cf
  cf="$(read_cfg_field "control_file")"
  if [[ -z "$cf" ]]; then
    cf="/data/adb/runidbg/control"
  fi
  printf '%s' "$cf"
}

write_control_cmd() {
  local pkg="$1"
  local directive="$2"
  # 本地展开 `\n` 并做 Base64 编码，彻底避免远端 root shell 的引号/通配符/`$` 展开与 `-` 参数注入
  local b64
  b64="$(printf '%b\n' "$directive" | base64 | tr -d '\r\n')"
  local root_ctrl
  root_ctrl="$(resolve_control_file)"
  local cache_dir="/data/user/0/${pkg}/cache/runidbg"
  local cache_ctrl="${cache_dir}/control"
  local uid
  uid="$(su_run "stat -c %u \"/data/user/0/${pkg}\" 2>/dev/null" || true)"

  # 单次 su_run 原子落盘 Root + App Cache 两路控制文件，消除双写入时间窗导致的重复触发
  if [[ -n "$uid" ]]; then
    su_run "mkdir -p \"$(dirname "$root_ctrl")\" \"$cache_dir\" && printf '%s' \"$b64\" | base64 -d > \"$root_ctrl\" && chmod 644 \"$root_ctrl\" && cp \"$root_ctrl\" \"$cache_ctrl\" && chown ${uid}:${uid} \"$cache_dir\" \"$cache_ctrl\" && chmod 700 \"$cache_dir\" && chmod 600 \"$cache_ctrl\""
  else
    su_run "mkdir -p \"$(dirname "$root_ctrl")\" \"$cache_dir\" && printf '%s' \"$b64\" | base64 -d > \"$root_ctrl\" && chmod 644 \"$root_ctrl\" && cp \"$root_ctrl\" \"$cache_ctrl\" && chmod 644 \"$cache_ctrl\""
  fi
  echo "==> 已写入热控制指令 \`${directive}\`:"
  echo "    - Root 通道: ${root_ctrl}"
  echo "    - App Cache: ${cache_ctrl}"
}

do_clean() {
  local pkg="$1"
  local out_dir
  out_dir="$(resolve_output_dir)"
  local cache_dir="/data/user/0/${pkg}/cache/runidbg"
  su_run "rm -f \"${out_dir}\"/*.rtrace \"${cache_dir}\"/*.rtrace 2>/dev/null || true"
  echo "==> 已清理旧 .rtrace:"
  echo "    - ${out_dir}"
  echo "    - ${cache_dir}"
}

do_pull() {
  local pkg="$1"
  local dest="${2:-./traces_${pkg}}"
  local out_dir
  out_dir="$(resolve_output_dir)"
  local cache_dir="/data/user/0/${pkg}/cache/runidbg"
  mkdir -p "$dest"

  local dirs=("$out_dir")
  if [[ "$cache_dir" != "$out_dir" ]]; then
    dirs+=("$cache_dir")
  fi

  local tmp_meta
  tmp_meta="$(mktemp)"
  trap 'rm -f "$tmp_meta"' RETURN

  # 收集两处目录的 (mtime, remote_path, basename)，按同名保留最新 mtime 去重
  for remote_dir in "${dirs[@]}"; do
    local lines
    lines="$(su_run "for f in \"${remote_dir}\"/*.rtrace; do [ -f \"\$f\" ] || continue; mt=\$(stat -c %Y \"\$f\" 2>/dev/null || echo 0); printf '%s\t%s\t%s\n' \"\$mt\" \"\$f\" \"\$(basename \"\$f\")\"; done" || true)"
    [[ -z "$lines" ]] && continue
    printf '%s\n' "$lines" >> "$tmp_meta"
  done

  local pulled=0
  if [[ -s "$tmp_meta" ]]; then
    local deduped
    deduped="$(sort -t $'\t' -k3,3 -k1,1nr "$tmp_meta" | awk -F '\t' '!seen[$3]++ { print $2 "\t" $3 }')"
    while IFS=$'\t' read -r remote_path bn; do
      [[ -z "$remote_path" || -z "$bn" ]] && continue
      local escaped_path
      escaped_path="$(sh_sq_escape "$remote_path")"
      # 使用 `adb exec-out` 原始二进制管道，避免 PTY \r\n 转换破坏 Zstd .rtrace 归档
      adb_run exec-out "su -c 'cat \"${escaped_path}\"'" > "${dest}/${bn}"
      local sz
      sz="$(wc -c < "${dest}/${bn}" | tr -d ' ')"
      echo "  [pulled] ${bn} (${sz} B) <- $(dirname "$remote_path")"
      pulled=$((pulled + 1))
    done <<< "$deduped"
  fi
  echo "==> 共拉取 ${pulled} 份 .rtrace 至 ${dest}"
}

case "$CMD" in
  clean)
    PKG="$(resolve_pkg "${1:-}")"
    do_clean "$PKG"
    ;;
  start|stop|reset)
    PKG="$(resolve_pkg "${1:-}")"
    write_control_cmd "$PKG" "$CMD"
    ;;
  probe|trace|enable|disable)
    PAT="${1:-*}"
    PKG="$(resolve_pkg "${2:-}")"
    write_control_cmd "$PKG" "${CMD} ${PAT}"
    ;;
  cmd)
    RAW_CMD="${1:-}"
    if [[ -z "$RAW_CMD" ]]; then
      echo "error: cmd 需要提供控制指令文本" >&2
      exit 1
    fi
    PKG="$(resolve_pkg "${2:-}")"
    write_control_cmd "$PKG" "$RAW_CMD"
    ;;
  pull)
    PKG="$(resolve_pkg "${1:-}")"
    do_pull "$PKG" "${2:-./traces_${PKG}}"
    ;;
  launch)
    PKG="$(resolve_pkg "${1:-}")"
    do_clean "$PKG"
    adb_run shell "am force-stop ${PKG}"
    adb_run logcat -c
    adb_run shell "monkey -p ${PKG} -c android.intent.category.LAUNCHER 1" >/dev/null
    echo "==> 已清理旧轨迹并启动 ${PKG}"
    ;;
  status)
    PKG="$(resolve_pkg "${1:-}")"
    OUT_DIR="$(resolve_output_dir)"
    CACHE_DIR="/data/user/0/${PKG}/cache/runidbg"
    ROOT_CTRL="$(resolve_control_file)"
    echo "=== Package: ${PKG} (PID: $(adb_run shell "pidof ${PKG} 2>/dev/null" | tr -d '\r' || echo NOT_RUNNING)) ==="
    echo "=== Root Control (${ROOT_CTRL}): $(su_run "cat \"$ROOT_CTRL\" 2>/dev/null" || echo '<none>') ==="
    echo "=== App Cache Control (${CACHE_DIR}/control): $(su_run "cat \"${CACHE_DIR}/control\" 2>/dev/null" || echo '<none>') ==="
    echo "=== Fallback latest_dir.txt: $(su_run "cat \"${CACHE_DIR}/latest_dir.txt\" 2>/dev/null" || echo '<none>') ==="
    echo "=== Traces in output_dir (${OUT_DIR}) ==="
    su_run "ls -lh \"${OUT_DIR}\"/*.rtrace 2>/dev/null || echo \"(empty)\""
    echo "=== Traces in app cache (${CACHE_DIR}) ==="
    su_run "ls -lh \"${CACHE_DIR}\"/*.rtrace 2>/dev/null || echo \"(empty)\""
    ;;
  triage)
    PKG="$(resolve_pkg "${1:-}")"
    DEST="${2:-./traces_${PKG}}"
    do_pull "$PKG" "$DEST"
    if command -v runidbg-cli >/dev/null 2>&1; then
      runidbg-cli triage "$DEST"
    else
      cargo run -q --bin runidbg-cli -- triage "$DEST"
    fi
    ;;
  *)
    echo "error: unknown command '$CMD'" >&2
    usage
    exit 1
    ;;
esac
