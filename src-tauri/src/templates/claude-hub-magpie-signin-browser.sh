#!/usr/bin/env bash
@@MARKER@@
# $BROWSER for the sandboxed Magpie safe sign-in flow. Runs INSIDE the L1 sandbox: validates the
# sign-in slot, lets Magpie record the URL, then hands it to the out-of-sandbox broker.
set -Eeuo pipefail
umask 077

HUB_ROOT=@@HUB_ROOT_Q@@
TARGET_URL="${1:-}"
if [[ -z "$TARGET_URL" || ! "$TARGET_URL" =~ ^https://[^[:space:]]+$ ]]; then
  printf '[Claude Proxy Hub] 安全拦截：Magpie 登录仅允许 https:// 链接。\n' >&2
  exit 1
fi

SIGNIN_ENV="$HUB_ROOT/runtime/magpie-signin.env"
if [[ ! -f "$SIGNIN_ENV" || -L "$SIGNIN_ENV" ]]; then
  printf '[Claude Proxy Hub] 安全拦截：未找到有效的 Magpie 登录通道授权。\n' >&2
  exit 1
fi
# shellcheck source=/dev/null
source "$SIGNIN_ENV"
now_ts="$(/bin/date +%s)"
if [[ -z "${SIGNIN_EXPIRES:-}" || "$now_ts" -gt "$SIGNIN_EXPIRES" ]]; then
  printf '[Claude Proxy Hub] 安全拦截：Magpie 登录通道已过期，请在软件中重新发起安全登录。\n' >&2
  exit 1
fi
if [[ ! "${SIGNIN_PORT:-}" =~ ^[0-9]+$ ]]; then
  printf '[Claude Proxy Hub] 安全拦截：登录通道端口无效，已阻止打开浏览器。\n' >&2
  exit 1
fi

# Only AFTER all checks: let Magpie's original BROWSER record .opened-url / callback state.
# It inherits the L1 sandbox, so it can neither reach the network nor launch the daily browser.
if [[ -n "${CLAUDE_HUB_MAGPIE_ORIG_BROWSER:-}" && -x "$CLAUDE_HUB_MAGPIE_ORIG_BROWSER" ]]; then
  "$CLAUDE_HUB_MAGPIE_ORIG_BROWSER" "$TARGET_URL" >/dev/null 2>&1 || true
fi

"$HUB_ROOT/bin/claude-hub-browser" --enqueue-magpie-signin "$TARGET_URL"
printf '\n[Claude Proxy Hub] 已把 Magpie 授权链接交给隔离浏览器启动器（仅走专属 IP 127.0.0.1:%s）。\n' "$SIGNIN_PORT" >&2
exit 0
