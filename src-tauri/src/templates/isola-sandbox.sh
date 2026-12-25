# ==============================================================================
# Kernel sandbox profiles (sandbox-exec), shared by the claude shim and the Antigravity launcher.
# A profile is inherited by every child process and cannot be widened from inside.
# ==============================================================================

# File rules common to every profile (last match wins, so they follow the network rules): no
# rewriting the scripts/config that unsandboxed launchd jobs and later launches run, no
# LaunchServices open, no other isolated Chrome, no container sockets.
sandbox_file_rules() {
  local prof="" hub_raw home_raw hub_phys home_phys hub home home_re ext dot h_pair hub_v home_v
  hub_raw="${HUB_ROOT%/}"
  home_raw="${HOME%/}"
  if [[ "$home_raw" == *'"'* ]]; then
    printf '已阻止启动：HOME 路径含双引号，无法生成沙箱规则。\n' >&2
    exit 1
  fi
  # Also resolve physical canonical paths so SBPL subpath/literal rules match kernel vnode paths
  # even when HOME or CLAUDE_HUB_HOME traverses a symlink (e.g. /tmp -> /private/tmp or external disk).
  hub_phys="$hub_raw"
  if [[ -d "$hub_raw" ]]; then
    hub_phys="$(cd -P "$hub_raw" 2>/dev/null && /bin/pwd -P || printf '%s' "$hub_raw")"
  fi
  home_phys="$home_raw"
  if [[ -d "$home_raw" ]]; then
    home_phys="$(cd -P "$home_raw" 2>/dev/null && /bin/pwd -P || printf '%s' "$home_raw")"
  fi
  # Emit rules for the raw path first, and also for the canonical path when it differs.
  for h_pair in "raw" "phys"; do
    if [[ "$h_pair" == "raw" ]]; then
      hub_v="$hub_raw"
      home_v="$home_raw"
    else
      [[ "$hub_phys" == "$hub_raw" && "$home_phys" == "$home_raw" ]] && continue
      hub_v="$hub_phys"
      home_v="$home_phys"
    fi
    hub="$(printf '%s' "${hub_v%/}" | /usr/bin/sed 's/[\\"]/\\&/g')"
    home="$(printf '%s' "${home_v%/}" | /usr/bin/sed 's/[\\"]/\\&/g')"
    home_re="$(printf '%s' "${home_v%/}" | /usr/bin/sed 's#[][\.*^$+?(){}|]#\\&#g')"
    prof+="(deny file-write* (subpath \"$hub/bin\") (subpath \"$hub/runtime/profiles\") (subpath \"$hub/runtime/enforced\") (subpath \"$hub/runtime/magpie-bindings\") (literal \"$hub/runtime/magpie-signin.env\") (literal \"$hub/runtime/split.env\") (subpath \"$hub/sing-box\") (literal \"$hub/state.json\") (subpath \"$hub/guard-staging\") (subpath \"$home/Library/LaunchAgents\") (literal \"$home/.local/bin/claude\") (literal \"$home/.local/bin/agy\") (subpath \"$hub/backups\") (literal \"$hub/runtime/default-account\") (subpath \"$hub/runtime/open-shim\") (subpath \"$hub/runtime/magpie-open-shim\") (subpath \"$hub/runtime/magpie-signin-open-shim\"))"
    # IDE-bundled claude redirects (any ~/.<ide>/extensions/anthropic.claude-code-*): no undoing them.
    prof+="(deny file-write* (regex #\"^$home_re/\\.[^/]+/extensions(/anthropic\\.claude-code[^/]*(/.*)?)?\$\"))"
    # Nor by renaming ~/.<ide> (or its extensions dir) and putting a fresh, unredirected copy there.
    for ext in "${home_v%/}"/.*/extensions; do
      case "$ext" in */./extensions|*/../extensions) continue ;; esac
      compgen -G "$ext/anthropic.claude-code*" >/dev/null || continue
      dot="$(printf '%s' "${ext%/extensions}" | /usr/bin/sed 's/[\\"]/\\&/g')"
      prof+="(deny file-write* (literal \"$dot\") (literal \"$dot/extensions\"))"
    done
    # Parents too: renaming a parent dir would otherwise let a child swap in its own bin/ or runtime/.
    prof+="(deny file-write* (literal \"$hub\") (literal \"$hub/runtime\") (literal \"$home\") (literal \"$home/Library\") (literal \"$home/Library/Application Support\") (literal \"$home/.local\") (literal \"$home/.local/bin\"))"
  done
  prof+='(deny lsopen)'
  prof+='(deny network-outbound (remote unix-socket (path-regex #"/SingletonSocket$")))'
  # Docker / Podman sockets (user-approved): container traffic would bypass the account port.
  prof+='(deny network-outbound (remote unix-socket (path-regex #"/[^/]*(docker|podman)[^/]*\.sock$")))'
  prof+='(deny network-outbound (remote unix-socket (path-regex #"/\.(lima|colima|orbstack)/")))'
  # Clash's control socket could switch modes or rewrite rules.
  prof+='(deny network-outbound (remote unix-socket (path-regex #"/[^/]*mihomo[^/]*\.sock$")))'
  printf '%s' "$prof"
}

sandbox_head_rules() {
  printf '%s' '(version 1)(allow default)(deny process-exec (literal "/usr/bin/open") (literal "/usr/bin/osascript") (literal "/bin/launchctl") (literal "/usr/bin/automator") (literal "/usr/bin/shortcuts"))(deny appleevent-send)(deny network-outbound)(allow network-outbound (remote unix-socket))'
}

require_port_number() {
  if [[ ! "$1" =~ ^[1-9][0-9]{0,4}$ ]] || (( $1 > 65535 )); then
    printf '已阻止启动：沙箱端口非法 (%s)。\n' "$1" >&2
    exit 1
  fi
}

# Strict profile (processes that only ever talk to Anthropic: Magpie backends, sign-in, status):
# nothing but the listed localhost ports.
build_sandbox_profile() {
  local allow_dns="$1"
  shift
  local prof p rules known=" @@KNOWN_PROXY_PORTS@@ "
  prof="$(sandbox_head_rules)"
  if [[ "$allow_dns" != "1" ]]; then
    prof+='(deny network-outbound (literal "/private/var/run/mDNSResponder"))'
  fi
  for p in "$@"; do
    [[ -z "$p" ]] && continue
    require_port_number "$p"
    # Clash / Surge / v2rayN / legacy docker ports are never reachable from inside this profile.
    if [[ "$known" == *" $p "* ]]; then
      printf '已阻止启动：端口 %s 属于常见本地代理端口（Clash / Surge / v2rayN 等），沙箱禁止放行。\n' "$p" >&2
      exit 1
    fi
    prof+="(allow network-outbound (remote ip \"localhost:$p\"))"
  done
  rules="$(sandbox_file_rules)" || exit 1
  printf '%s%s' "$prof" "$rules"
}

# Split profile (processes that run the user's tools): only web ports (80/443) are forced through a
# local proxy, whose rules send Claude / Antigravity to their node and everything else to Clash.
# Every other port works directly. Every local port is reachable except the ones listed in $1.
build_session_profile() {
  local prof p rules
  prof="$(sandbox_head_rules)"
  prof+='(allow network-outbound (remote tcp "*:*") (remote udp "*:*"))'
  prof+='(deny network-outbound (remote tcp "*:80") (remote udp "*:80") (remote tcp "*:443") (remote udp "*:443"))'
  prof+='(allow network-outbound (remote tcp "localhost:*") (remote udp "localhost:*"))'
  for p in $1; do
    require_port_number "$p"
    prof+="(deny network-outbound (remote tcp \"localhost:$p\") (remote udp \"localhost:$p\"))"
  done
  rules="$(sandbox_file_rules)" || exit 1
  printf '%s%s' "$prof" "$rules"
}

# Ports and Clash settings written by Isola.
load_split_env() {
  local f="$HUB_ROOT/runtime/split.env"
  [[ -f "$f" && ! -L "$f" ]] || return 1
  # shellcheck source=/dev/null
  source "$f"
}

# The user's Clash may be reached directly (git / ssh are often pinned to it) only while its own
# rules still refuse Claude: the guard rules are present and the mode is "rule" (global and direct
# ignore rules). config.yaml holds the live mode; the runtime file is the fallback.
clash_guard_ok() {
  local d="$HOME/Library/Application Support/io.github.clash-verge-rev.clash-verge-rev" f mode=""
  [[ -f "$d/clash-verge.yaml" ]] || return 1
  /usr/bin/grep -q 'DOMAIN-SUFFIX,anthropic.com,REJECT' "$d/clash-verge.yaml" || return 1
  for f in "$d/config.yaml" "$d/clash-verge.yaml"; do
    [[ -f "$f" ]] || continue
    mode="$(/usr/bin/awk '/^mode:/ {print tolower($2); exit}' "$f" | /usr/bin/tr -d "\"'\r")"
    [[ -n "$mode" ]] && break
  done
  [[ "$mode" == rule ]]
}

# Local ports a split session must not reach: every residential / other-account port, known
# third-party proxies and browser control ports. $1 = ports it may use, $2 = extra ports to deny.
session_deny_ports() {
  local allow=" $1 " p out=" "
  if clash_guard_ok; then allow+="${CLASH_PORT:-} "; fi
  for p in $BLOCKED_PORTS ${SPLIT_ACCOUNT_PORTS:-} ${SPLIT_SHELL_PORT:-} ${SPLIT_AG_PORT:-} ${2:-}; do
    [[ "$allow" == *" $p "* || "$out" == *" $p "* ]] || out+="$p "
  done
  printf '%s' "$out"
}

# macOS refuses a nested sandbox-exec. Only when provably inside a profile that already blocks
# direct web access may a program start without a wrapper of its own (the outer one is inherited).
already_confined() {
  ! /usr/bin/sandbox-exec -p '(version 1)(allow default)' /usr/bin/true >/dev/null 2>&1 \
    && [[ "$(/usr/bin/nc -z -v -G 2 198.51.100.77 443 2>&1 || true)" == *"not permitted"* ]] \
    && [[ "$(/usr/bin/nc -z -v -G 2 198.51.100.77 80 2>&1 || true)" == *"not permitted"* ]]
}

# Kernel self-test of a split profile, then run "$@" inside it. Direct web and every denied local
# port must be refused by the kernel, otherwise nothing is started.
run_confined() {
  local sb="$1" deny="$2" probe out want=2 got p
  shift 2
  probe='/usr/bin/nc -z -v -G 2 198.51.100.1 443; /usr/bin/nc -z -v -G 2 198.51.100.1 80'
  for p in $deny; do
    probe+="; /usr/bin/nc -z -v -G 1 127.0.0.1 $p"
    want=$((want + 1))
  done
  out="$(/usr/bin/sandbox-exec -p "$sb" /bin/bash -c "$probe" 2>&1 || true)"
  got="$(printf '%s\n' "$out" | /usr/bin/grep -c 'not permitted' || true)"
  if [[ "$got" != "$want" ]]; then
    printf '已阻止启动：系统沙箱自检未通过（应拦截 %s 项，实际 %s 项）。\n' "$want" "$got" >&2
    exit 1
  fi
  exec /usr/bin/sandbox-exec -p "$sb" "$@"
}
