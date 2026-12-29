#!/usr/bin/env bash
# Smoke : обёртки common/ipt.sh ждут xtables-lock (fork).
#
# Фейковые iptables/ip6tables в PATH играют три поколения :
#   new  - iptables 1.8.x : принимает -w N и голый -w
#   old  - entware 1.4.21 : -w N -> «Bad argument», голый -w принимается
#   none - совсем старый : -w не знает
# и «занятый lock» (файл lock / lock6) : вызов без -w падает сразу и молча,
# вызов с -w ждёт и проходит. Ничего не трогает в системе : состояние таблиц
# и журнал вызовов лежат во временной папке.
#
# Прогоняется под bash, sh и dash (строгий POSIX), busybox sh - если есть.
set -u
REPO=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
BIN="$TMP/bin"
ST="$TMP/st"
HARNESS="$TMP/harness.sh"
mkdir -p "$BIN" "$ST"

fail() { printf 'FAIL: %s\n' "$1" >&2; exit 1; }
count() { grep -c -- "$1" "$ST/calls.log" 2>/dev/null || true; }
need() { [ "$(count "$1")" = "$2" ] || fail "$3: ожидалось $2 вызовов «$1», получилось $(count "$1")"; }
want() { grep -q -- "$1" "$ST/calls.log" || fail "$2: нет вызова «$1»"; }
unwant() { ! grep -q -- "$1" "$ST/calls.log" || fail "$2: неожиданный вызов «$1»"; }
has() { grep -Fxq -- "-A $1 $2" "$ST/$3" 2>/dev/null || fail "$4: нет правила «$2» в $1 ($3)"; }
hasnt() { ! grep -Fxq -- "-A $1 $2" "$ST/$3" 2>/dev/null || fail "$4: правило «$2» осталось в $1 ($3)"; }

# ---- фейк (POSIX sh) ----
cat > "$BIN/iptables" <<'EOF'
#!/bin/sh
ST=${FAKE_STATE:?}
me=${0##*/}
mode=${FAKE_WAIT_MODE:-new}
orig="$*"
echo "$me: $orig" >> "$ST/calls.log"
saww=0
wnum=0
case "$1" in
	-w)
		case "${2:-}" in ''|*[!0-9]*) ;; *) shift; wnum=1 ;; esac
		shift
		saww=1
		case "$mode" in
			old) [ "$wnum" = 1 ] && { echo "iptables v1.4.21: Bad argument \`5'" >&2; exit 1; } ;;
			none) echo "iptables: unrecognized option '-w'" >&2; exit 2 ;;
		esac
		;;
esac
# занятый lock : вызов без ожидания падает сразу (init направляет stderr в /dev/null)
if [ -f "$ST/lock" ] && [ "$saww" = 0 ]; then
	echo "xtables-lock: Resource temporarily unavailable" >&2
	exit 4
fi
table=filter
prev=
for a in "$@"; do
	[ "$prev" = -t ] && table=$a
	prev=$a
done
while [ $# -gt 0 ]; do
	case "$1" in
		-C|-I|-A|-D|-L|-N) break ;;
		*) shift ;;
	esac
done
f="$ST/$me.$table"
op=$1
case "$op" in -C|-I|-A|-D) [ -f "$f" ] || : > "$f" ;; esac
chain=$2
shift 2
rule=
skip=0
# текст правила ; из него убираем -t <таблица>
for a in "$@"; do
	[ "$skip" = 1 ] && { skip=0; continue; }
	[ "$a" = -t ] && { skip=1; continue; }
	rule="$rule${rule:+ }$a"
done
r=$rule
case "$op" in
	-L) exit 0 ;;
	-N) [ -f "$f" ] || : > "$f"; echo "-N $chain" >> "$f" ;;
	-A) printf -- '-A %s %s\n' "$chain" "$r" >> "$f" ;;
	-I) [ "${r%% *}" = 1 ] && r=${r#1 }
		awk -v c="$chain" -v x="$r" '!done && index($0, "-A " c " ") == 1 { print "-A " c " " x; done=1 } { print } END { if (!done) print "-A " c " " x }' "$f" > "$f.tmp" && mv -f "$f.tmp" "$f" ;;
	-C) grep -Fxq -e "-A $chain $r" "$f" ;;
	-D) awk -v x="-A $chain $r" 'found != 1 && $0 == x { found = 1; next } { print }' "$f" > "$f.tmp" && mv -f "$f.tmp" "$f" ;;
	*) exit 0 ;;
esac
EOF
cp "$BIN/iptables" "$BIN/ip6tables"
chmod +x "$BIN"/*

# ---- harness : подмешивает common/ipt.sh и повторяет типовой сценарий init ----
cat > "$HARNESS" <<'EOF'
REPO=${HARNESS_REPO:?}
. "$REPO/common/ipt.sh"
on_off_function() { [ "$3" = 1 ] && "$1" "$@" || "$2" "$@"; }
R='POSTROUTING -t mangle -p tcp -j NFQUEUE'
R6='INPUT -t mangle -p udp -j NFQUEUE'
case "${HARNESS_CASE:-}" in
  v4only) ipt $R; ipt $R ;;
  check)
	FW_EXTRA_PRE='-m comment --comment zapret'
	ipt $R
	FW_EXTRA_PRE=
	ipt $R ;;
  del)
	iptables -t mangle -A POSTROUTING -p tcp -j NFQUEUE 2>/dev/null
	: > "$FAKE_STATE/lock"
	ipt_del $R ;;
  both)
	ipt $R
	ipt6 $R6
	ipt $R
	ipt6 $R6 ;;
esac
exit 0
EOF

# run <mode> <case> <lock|-> <shell...> : lock занимает xtables-lock обоих семейств
run() {
  local mode=$1 hcase=$2 lock=$3 out rc
  shift 3
  rm -rf "$ST"; mkdir -p "$ST"
  [ "$lock" = - ] || : > "$ST/lock"
  out=$(FAKE_STATE="$ST" FAKE_WAIT_MODE="$mode" HARNESS_REPO="$REPO" HARNESS_CASE="$hcase" \
    PATH="$BIN:$PATH" "$@" "$HARNESS" 2>&1)
  rc=$?
  [ "$rc" = 0 ] || fail "$mode/$hcase $*: harness вернул $rc : $out"
  [ -z "$out" ] || [ "${ALLOW_NOISE:-}" = 1 ] || fail "$mode/$hcase $*: шум : $out"
}

suite() {
  local s="$*"
  # 1.8.x : проба -w 5 проходит, все вызовы правил идут с -w 5 и переживают занятый lock.
  run new both lock "$@"
  need "iptables: -w 5 -L -n" 1 "1 $s"; need "ip6tables: -w 5 -L -n" 1 "1 $s"
  need "iptables: -w 5 -C $R" 2 "1 $s"; need "iptables: -w 5 -I $R" 1 "1 $s"
  need "ip6tables: -w 5 -I $R6" 1 "1 $s"
  has POSTROUTING "-p tcp -j NFQUEUE" iptables.mangle "1 $s"; has INPUT "-p udp -j NFQUEUE" ip6tables.mangle "1 $s"
  unwant "iptables: -w -L -n" "1 $s"

  # 1.4.21 : -w 5 отвергнут, используется голый -w.
  run old both lock "$@"
  need "iptables: -w 5 -L -n" 1 "2 $s"; need "iptables: -w -L -n" 1 "2 $s"
  want "iptables: -w -C $R" "2 $s"; want "iptables: -w -I $R" "2 $s"
  want "ip6tables: -w -L -n" "2 $s"; want "ip6tables: -w -I $R6" "2 $s"
  has POSTROUTING "-p tcp -j NFQUEUE" iptables.mangle "2 $s"; has INPUT "-p udp -j NFQUEUE" ip6tables.mangle "2 $s"

  # совсем старый iptables : без ожидания, как раньше (правило при занятом lock теряется,
  # iptables ругается в stderr на вставке).
  ALLOW_NOISE=1
  run none both lock "$@"
  unset ALLOW_NOISE
  need "iptables: -w 5 -L -n" 1 "3 $s"; need "iptables: -w -L -n" 1 "3 $s"
  need "iptables: -C $R" 2 "3 $s"; need "iptables: -I $R" 2 "3 $s"
  unwant "iptables: -w 5 -C" "3 $s"; unwant "iptables: -w -C" "3 $s"
  unwant "ip6tables: -w -C" "3 $s"; unwant "ip6tables: -w -I" "3 $s"
  hasnt POSTROUTING "-p tcp -j NFQUEUE" iptables.mangle "3 $s"

  # без lock : -C уже стоящего правила тоже с ожиданием, повторной вставки нет,
  # FW_EXTRA_PRE пользователя стоит после опции ожидания.
  run new check - "$@"
  need "iptables: -w 5 -L -n" 1 "4 $s"
  need "iptables: -w 5 -m comment --comment zapret -C $R" 1 "4 $s"
  need "iptables: -w 5 -m comment --comment zapret -I $R" 1 "4 $s"
  need "iptables: -w 5 -C $R" 1 "4 $s"
  need "iptables: -w 5 -I $R" 0 "4 $s"
  # IPv6-проба не делается, пока ip6tables не позвали.
  need "ip6tables: " 0 "4 $s"

  # ipt_del снимает существующее правило и тоже ждёт lock (harness занимает lock после вставки).
  run new del - "$@"
  want "iptables: -w 5 -C $R" "5 $s"; want "iptables: -w 5 -D $R" "5 $s"
  hasnt POSTROUTING "-p tcp -j NFQUEUE" iptables.mangle "5 $s"

  # только IPv4 : v6-проба не делается.
  run new v4only - "$@"
  need "iptables: -w 5 -L -n" 1 "6 $s"; need "ip6tables: " 0 "6 $s"
}

R='POSTROUTING -t mangle -p tcp -j NFQUEUE'
R6='INPUT -t mangle -p udp -j NFQUEUE'
suite bash
suite sh
command -v dash >/dev/null 2>&1 && suite dash
command -v busybox >/dev/null 2>&1 && suite 'busybox sh' busybox sh
echo 'ipt lock smoke ok'
