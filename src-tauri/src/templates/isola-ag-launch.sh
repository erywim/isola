#!/usr/bin/env bash
@@MARKER@@
# Antigravity (agy and the desktop app's language server): Google traffic takes the Antigravity
# node, everything else goes through the user's Clash. Usage: isola-ag-launch <real-binary> [args...]
set -Eeuo pipefail

HUB_ROOT=@@HUB_ROOT_Q@@
real="$1"
shift

@@SANDBOX_FNS@@
@@GUARD_FNS@@

if ! load_split_env || [[ -z "${SPLIT_AG_PORT:-}" ]]; then
  printf '[Isola] 已阻止启动：Antigravity 账号尚未绑定节点，请打开 Isola 绑定后重试。\n' >&2
  exit 1
fi

proxy="http://127.0.0.1:$SPLIT_AG_PORT"
export HTTP_PROXY="$proxy" HTTPS_PROXY="$proxy" ALL_PROXY="$proxy"
export http_proxy="$proxy" https_proxy="$proxy" all_proxy="$proxy"
export GRPC_PROXY="$proxy" grpc_proxy="$proxy"
export NO_PROXY="localhost,127.0.0.1,::1,[::1]" no_proxy="localhost,127.0.0.1,::1,[::1]"
export NODE_USE_ENV_PROXY=1
unset NO_GRPC_PROXY no_grpc_proxy

# Started from inside a session: that sandbox is inherited, it can only be stricter.
if already_confined; then
  exec "$real" "$@"
fi
if ! require_hub_listener "$SPLIT_AG_PORT"; then
  printf '[Isola] 已阻止启动：端口 %s 未由 Isola 代理引擎监听，请打开 Isola 启动代理引擎。\n' "$SPLIT_AG_PORT" >&2
  exit 1
fi
if [[ -n "${AG_DETOUR_PORT:-}" ]] && ! /usr/bin/nc -z -G 1 127.0.0.1 "$AG_DETOUR_PORT" >/dev/null 2>&1; then
  demand_dir="$HUB_ROOT/runtime/demand"
  [[ -d "$demand_dir" ]] || /bin/mkdir -m 700 -p "$demand_dir" 2>/dev/null || true
  if printf '%s\t%s\t%s\n' "$(/bin/date +%s)" "$AG_DETOUR_PORT" "Antigravity 节点需要 Clash 跳板" > "$demand_dir/clash.tmp.$$" 2>/dev/null; then
    /bin/chmod 600 "$demand_dir/clash.tmp.$$" 2>/dev/null || true
    /bin/mv -f "$demand_dir/clash.tmp.$$" "$demand_dir/clash" 2>/dev/null || /bin/rm -f "$demand_dir/clash.tmp.$$" 2>/dev/null || true
  fi
  printf '[Isola] 已阻止启动：Antigravity 绑定的节点已开启 Clash 跳板，但本机 Clash (127.0.0.1:%s) 未运行，请先启动 Clash Verge（规则模式）。\n' "$AG_DETOUR_PORT" >&2
  exit 1
fi
deny="$(session_deny_ports "$SPLIT_AG_PORT $SPLIT_SHELL_PORT ${SPLIT_ACCOUNT_PORTS:-}")"
sb="$(build_session_profile "$deny")" || exit 1
# Only Antigravity's own requests have to stay on the node: containers stay usable, and commands
# of the desktop server may open apps (its sign-in happens in the app shell, not here). agy keeps
# the open deny: its sign-in would otherwise open the everyday browser from the real IP.
sb+='(allow network-outbound (remote unix-socket (path-regex #"/[^/]*(docker|podman)[^/]*\.sock$")) (remote unix-socket (path-regex #"/\.(lima|colima|orbstack)/")))'
case "$real" in
  */language_server*)
    sb+='(allow process-exec (literal "/usr/bin/open") (literal "/usr/bin/osascript") (literal "/bin/launchctl") (literal "/usr/bin/automator") (literal "/usr/bin/shortcuts"))(allow lsopen)(allow appleevent-send)'
    ;;
esac
run_confined "$sb" "$deny" "$real" "$@"
