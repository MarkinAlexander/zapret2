#!/usr/bin/env bash
# Smoke : apply одного семейства и самодостаточный sysv init (fork).
#
# 1. ZAPRET_FW_FAMILY=4|6 : zapret_apply_firewall трогает правила только
#    одного семейства (порт-сеты и create_ipset - один раз на оба), очистка
#    10-keenetic-udp-fix в таком прогоне пропускается ; пустое или чужое
#    значение - оба семейства, как раньше.
# 2. init.d/sysv/zapret2 : подкоманды start-fw4 / start-fw6 задают семейство,
#    прочие команды на месте ; метки Z2R_INIT_API (init) и
#    ZAPRET2_FW_FAMILY_API (functions) читаются построчно ; bind-fix и модули
#    ядра ограничены Keenetic ; run_daemon разрывает связь с терминалом.
# Фейки iptables/ip6tables/ipset только пишут вызовы в журнал.
# Прогоняется под bash, sh и dash (строгий POSIX), busybox sh - если есть.
set -u
REPO=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
BIN="$TMP/bin"
ST="$TMP/st"
BASE="$TMP/zapret2"
HARNESS="$TMP/harness.sh"
mkdir -p "$BIN" "$ST" "$BASE/common"

fail() { printf 'FAIL: %s\n' "$1" >&2; exit 1; }
count() { grep -c -- "$1" "$ST/calls.log" 2>/dev/null || true; }
need() { [ "$(count "$1")" = "$2" ] || fail "$3: ожидалось $2 вызовов «$1», получилось $(count "$1"); журнал: $(tr '\n' ';' < "$ST/calls.log" | cut -c1-400)"; }
any() { [ "$(count "$1")" -gt 0 ] || fail "$2: нет вызова «$1»"; }
none() { [ "$(count "$1")" = 0 ] || fail "$2: неожиданный вызов «$1»"; }

for f in iptables ip6tables; do
  printf '#!/bin/sh\necho "%s: $*" >> "$FAKE_STATE/calls.log"\nexit 0\n' "$f" > "$BIN/$f"
done
cat > "$BIN/ipset" <<'EOF'
#!/bin/sh
echo "ipset: $*" >> "$FAKE_STATE/calls.log"
exit 0
EOF
printf '#!/bin/sh\necho "udfix" >> "$FAKE_STATE/calls.log"\n' > "$BASE/common/keenetic-udp-fix-remove.sh"
chmod +x "$BIN"/*

cat > "$HARNESS" <<'EOF'
REPO=${HARNESS_REPO:?}
. "$REPO/common/base.sh"
. "$REPO/common/fwtype.sh"
. "$REPO/common/ipt.sh"
. "$REPO/common/linux_fw.sh"
# проходные функции, как в init.d/sysv/functions (в openwrt-варианте тот же смысл)
fw_nfqws_post4() { _fw_nfqws_post4 $1 "$2" $3 "$IFACE_WAN"; }
fw_nfqws_post6() { _fw_nfqws_post6 $1 "$2" $3 "${IFACE_WAN6:-$IFACE_WAN}"; }
fw_nfqws_pre4() { _fw_nfqws_pre4 $1 "$2" $3 "$IFACE_WAN"; }
fw_nfqws_pre6() { _fw_nfqws_pre6 $1 "$2" $3 "${IFACE_WAN6:-$IFACE_WAN}"; }
create_ipset() { echo "create_ipset $*" >> "$FAKE_STATE/calls.log"; }
custom_runner() { echo "custom_runner $*" >> "$FAKE_STATE/calls.log"; }
QNUM=300 DESYNC_MARK=0x40000000 IFACE_WAN=eth3 NFQWS2_ENABLE=1
NFQWS2_PORTS_TCP=80,443 NFQWS2_PORTS_UDP=443
NFQWS2_TCP_PKT_OUT=20 NFQWS2_TCP_PKT_IN=10 NFQWS2_UDP_PKT_OUT=5 NFQWS2_UDP_PKT_IN=3
FILTER_TTL_EXPIRED_ICMP=1 MODE_FILTER=hostlist FWTYPE=iptables ZAPRET_BASE=${HARNESS_BASE:?}
case "${HARNESS_CASE:-}" in
  4) ZAPRET_FW_FAMILY=4 ;;
  6) ZAPRET_FW_FAMILY=6 ;;
  both) ZAPRET_FW_FAMILY= ;;
  garbage) ZAPRET_FW_FAMILY=x ;;
  4off) ZAPRET_FW_FAMILY=4; DISABLE_IPV4=1 ;;
esac
zapret_apply_firewall
exit 0
EOF

# apply <case> <shell...>
apply() {
  local hcase=$1 out rc
  shift
  rm -rf "$ST"; mkdir -p "$ST"; : > "$ST/calls.log"
  out=$(FAKE_STATE="$ST" HARNESS_REPO="$REPO" HARNESS_BASE="$BASE" HARNESS_CASE="$hcase" \
    PATH="$BIN:$PATH" "$@" "$HARNESS" 2>&1)
  rc=$?
  [ "$rc" = 0 ] || fail "apply/$hcase $*: rc=$rc, вывод: $out"
  case "$out" in *"Applying iptables"*) ;; *) fail "apply/$hcase $*: init не дошёл до правил : $out" ;; esac
  return 0
}

family_suite() {
  local s="$*"
  apply 4 "$@"
  any "^iptables: " "4 $s"; none "^ip6tables: " "4 $s"
  # семейство-ограниченный apply не платит за create_ipset no-update и читает каждый порт-сет один раз
  need "^create_ipset no-update$" 0 "4 $s"; need "^udfix$" 0 "4 $s"
  need "^ipset: save zport_tcp$" 1 "4 $s"; need "^ipset: save zport_udp$" 1 "4 $s"
  any "^iptables: -w 5 -C .*-j NFQUEUE --queue-num 300 " "4 $s"
  any "^iptables: -w 5 -C POSTROUTING -t mangle -m mark --mark 0x40000000/0x40000000 -j CONNMARK" "4 $s"
  any "^iptables: -w 5 -C INPUT -p icmp " "4 $s"
  need "^custom_runner zapret_custom_firewall 1$" 1 "4 $s"

  apply 6 "$@"
  none "^iptables: " "6 $s"; any "^ip6tables: " "6 $s"
  need "^create_ipset no-update$" 0 "6 $s"; need "^udfix$" 0 "6 $s"
  any "^ip6tables: -w 5 -C .*-j NFQUEUE --queue-num 300 " "6 $s"
  any "^ip6tables: -w 5 -C INPUT -p icmpv6 " "6 $s"

  # пустое и чужое значение : оба семейства и очистка udp-fix, как раньше
  apply both "$@"
  any "^iptables: " "both $s"; any "^ip6tables: " "both $s"; need "^udfix$" 1 "both $s"
  need "^create_ipset no-update$" 1 "both $s"
  apply garbage "$@"
  any "^iptables: " "garbage $s"; any "^ip6tables: " "garbage $s"; need "^udfix$" 1 "garbage $s"

  # семья выключена в конфиге : правил этой семьи нет вообще. Маскарад udp
  #keenetic_udp_masq от DISABLE_IPV4 не зависит и на настоящем Keenetic
  # (есть /bin/ndm) ставится и при выключенном IPv4 — как в исходном коде.
  apply 4off "$@"
  none "^iptables: .*-j NFQUEUE" "4off $s"; none "^iptables: .*-j CONNMARK" "4off $s"; none "^iptables: .*-j DROP" "4off $s"
  none "^ip6tables: " "4off $s"
  need "^create_ipset no-update$" 0 "4off $s"
}

# ---- init : диспетчер подкоманд ----
sed -n '/^case "\$1" in/,/^esac/p' "$REPO/init.d/sysv/zapret2" > "$TMP/dispatch.sh"
{
  echo 'echo "cmd=$1 family=${ZAPRET_FW_FAMILY:-both}" >> "$FAKE_STATE/calls.log"'
  for f in zapret_apply_firewall zapret_unapply_firewall do_start do_stop zapret_run_daemons \
           zapret_stop_daemons zapret_reload_ifsets zapret_list_ifsets zapret_list_table; do
    echo "$f() { echo \"fn=$f family=\${ZAPRET_FW_FAMILY:-both}\" >> \"\$FAKE_STATE/calls.log\"; }"
  done
  echo 'SCRIPT=$0'
  cat "$TMP/dispatch.sh"
} > "$TMP/init_dispatch.sh"

init_suite() {
  local s="$*" c want out rc
  for c in start-fw4 start_fw4 start-fw6 start_fw6 start-fw stop restart; do
    rm -rf "$ST"; mkdir -p "$ST"; : > "$ST/calls.log"
    out=$(FAKE_STATE="$ST" "$@" "$TMP/init_dispatch.sh" "$c" 2>&1); rc=$?
    [ "$rc" = 0 ] && [ -z "$out" ] || fail "init $c $s: rc=$rc, вывод: $out"
    case "$c" in
      start-fw4|start_fw4) want='fn=zapret_apply_firewall family=4' ;;
      start-fw6|start_fw6) want='fn=zapret_apply_firewall family=6' ;;
      start-fw) want='fn=zapret_apply_firewall family=both' ;;
      stop) want='fn=do_stop family=both' ;;
      restart) want='fn=do_start family=both' ;;
    esac
    grep -qx "$want" "$ST/calls.log" || fail "init $c $s: ожидалась строка «$want», журнал: $(tr '\n' ';' < "$ST/calls.log")"
  done
  rm -rf "$ST"; mkdir -p "$ST"
  out=$(FAKE_STATE="$ST" "$@" "$TMP/init_dispatch.sh" bogus 2>&1); rc=$?
  [ "$rc" = 1 ] && [ -n "$out" ] || fail "init $s: неизвестная команда должна давать usage и код 1 (rc=$rc)"
  case "$out" in *start-fw4*start-fw6*) ;; *) fail "init $s: usage без start-fw4/start-fw6" ;; esac
}

# ---- статика : метки и ограничения ----
grep -qx 'Z2R_INIT_API=1' "$REPO/init.d/sysv/zapret2" || fail 'init: нет метки Z2R_INIT_API=1 отдельной строкой'
# признак start-fw4/6 хук читает из самого init : он и принимает команду
grep -qx 'ZAPRET2_FW_FAMILY_API=1' "$REPO/init.d/sysv/zapret2" || fail 'init: нет метки ZAPRET2_FW_FAMILY_API=1 отдельной строкой'
grep -qx 'ZAPRET2_FW_FAMILY_API=1' "$REPO/init.d/sysv/functions" || fail 'functions: нет метки ZAPRET2_FW_FAMILY_API=1 отдельной строкой'
awk '/^z2r_bindfix_wanted\(\)/,/^}/' "$REPO/init.d/sysv/zapret2" | grep -v '^\s*#' | sed '1,/^{/d' | head -n 1 | grep -qx '	z2r_is_keenetic || return 1' || fail 'init: bind-fix не ограничен Keenetic'
grep -q 'z2r_is_keenetic && z2r_keenetic_modules' "$REPO/init.d/sysv/zapret2" || fail 'init: модули ядра не ограничены Keenetic'
[ "$(grep -c '</dev/null' "$REPO/init.d/sysv/zapret2")" -ge 3 ] || fail 'init: run_daemon без </dev/null'
[ "$(grep -c '2>>"\$ERRLOG"' "$REPO/init.d/sysv/zapret2")" -eq 3 ] || fail 'init: run_daemon без ERRLOG'
! grep -q 'PIDILE' "$REPO/init.d/sysv/zapret2" || fail 'init: опечатка в PIDFILE'
# systemd : Type=forking без PIDFile убивает демонов сразу после ExecStart (systemd 249, живой случай)
grep -qx 'Type=oneshot' "$REPO/init.d/systemd/zapret2.service" || fail 'unit: Type=oneshot обязателен'
grep -qx 'RemainAfterExit=yes' "$REPO/init.d/systemd/zapret2.service" || fail 'unit: RemainAfterExit=yes обязателен'
! grep -q '^Type=forking\|^GuessMainPID=\|^TimeoutSec=' "$REPO/init.d/systemd/zapret2.service" || fail 'unit: вернулись forking/GuessMainPID/TimeoutSec'
# bash-измы : init работает под busybox ash и dash (комментарии не в счёт)
BASHISM='\$\{[A-Za-z_]+(\^\^|,,)\}|\$\{![A-Za-z_]|BASH_SOURCE|&>|\[\[ |\$'"'"'|read -a|declare |typeset '
if grep -nE "$BASHISM" "$REPO/init.d/sysv/zapret2" | grep -vE '^[0-9]+:\s*#' | grep -q .; then
  fail "init: bash-изм : $(grep -nE "$BASHISM" "$REPO/init.d/sysv/zapret2" | grep -vE '^[0-9]+:\s*#' | head -n 1)"
fi
for sh in bash sh dash; do
  command -v "$sh" >/dev/null 2>&1 || continue
  "$sh" -n "$REPO/init.d/sysv/zapret2" || fail "$sh -n init.d/sysv/zapret2"
  "$sh" -n "$REPO/init.d/sysv/functions" || fail "$sh -n init.d/sysv/functions"
done

family_suite bash
family_suite sh
command -v dash >/dev/null 2>&1 && family_suite dash
init_suite bash
init_suite sh
command -v dash >/dev/null 2>&1 && init_suite dash
if command -v busybox >/dev/null 2>&1; then family_suite busybox sh; init_suite busybox sh; fi
echo 'fw family smoke ok'
