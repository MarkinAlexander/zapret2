#!/usr/bin/env bash
# Smoke : порт-сеты и create_ipset no-update не делают лишней работы (fork).
#
# Фейковый ipset в PATH хранит сеты в файлах и пишет вызовы в журнал :
#   ipt_port_ipset (common/ipt.sh) - flush и restore только при отличии
#     состава, иначе один "ipset save";
#   create_ipset.sh no-update - существующие сеты находит одним
#     "ipset list -n" и создаёт только недостающие.
# Прогоняется под bash, sh и dash (строгий POSIX), busybox sh - если есть.
set -u
REPO=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
BIN="$TMP/bin"
ST="$TMP/st"
mkdir -p "$BIN" "$ST"

fail() { printf 'FAIL: %s\n' "$1" >&2; exit 1; }
count() { grep -c -- "$1" "$ST/calls.log" 2>/dev/null || true; }
need() { [ "$(count "$1")" = "$2" ] || fail "$3: ожидалось $2 вызовов «$1», получилось $(count "$1"); журнал: $(tr '\n' ';' < "$ST/calls.log")"; }
lines() { [ "$(wc -l < "$ST/calls.log" | tr -d ' ')" = "$1" ] || fail "$2: ожидалось $1 вызовов ipset, получилось $(tr '\n' ';' < "$ST/calls.log")"; }
setis() { [ "$(tr '\n' ' ' < "$ST/set.$1")" = "$2" ] || fail "$3: сет $1 = «$(tr '\n' ' ' < "$ST/set.$1")», ожидалось «$2»"; }

cat > "$BIN/ipset" <<'EOF'
#!/bin/sh
ST=${FAKE_STATE:?}
echo "ipset: $*" >> "$ST/calls.log"
ignore=0
while :; do
	case "$1" in
		-q) shift; exec 2>/dev/null ;;	# -q глушит сообщения об ошибках
		-!|--exist) ignore=1; shift ;;
		*) break ;;
	esac
done
case "$1" in
	save)
		name=$2
		[ "${FAKE_IPSET_NO_SAVE:-}" = 1 ] && { echo "ipset v6: unknown command save" >&2; exit 2; }
		[ -f "$ST/set.$name" ] || { echo "ipset: set $name is not created" >&2; exit 1; }
		echo "create $name bitmap:port range 0-65535"
		sed "s/^/add $name /" "$ST/set.$name" ;;
	list)
		[ "${FAKE_IPSET_NO_LIST:-}" = 1 ] && { echo "ipset: unknown option -n" >&2; exit 2; }
		ls "$ST" | sed -n 's/^set\.//p' ;;
	create)
		name=$2
		[ -f "$ST/set.$name" ] && { echo "ipset: set $name already exists" >&2; exit 1; }
		: > "$ST/set.$name" ;;
	flush)
		name=$2
		[ -f "$ST/set.$name" ] || { echo "ipset: set $name is not created" >&2; exit 1; }
		: > "$ST/set.$name" ;;
	restore)
		# FAKE_IPSET_RANGE=split (ipset 7.x, по умолчанию) хранит диапазон отдельными
		# элементами, joined (6.x) - одной строкой "a-b" (наблюдение на openwrt, ipset 7.21)
		while read -r op name el; do
			[ "$op" = add ] || continue
			if [ -f "$ST/set.$name" ]; then
				case "$el" in *-*) a=${el%-*}; b=${el#*-} ;; *) a=$el; b=$el ;; esac
				if [ "$a" = "$b" ] || [ "${FAKE_IPSET_RANGE:-split}" = joined ]; then
					cur="|$(tr '\n' '|' < "$ST/set.$name")"
					case "$cur" in *"|$el|"*) ;; *) echo "$el" >> "$ST/set.$name" ;; esac
				else
					cur="|$(tr '\n' '|' < "$ST/set.$name")"
					while [ "$a" -le "$b" ]; do
						case "$cur" in *"|$a|"*) ;; *) echo "$a" >> "$ST/set.$name" ;; esac
						a=$((a + 1))
					done
				fi
			else
				[ "$ignore" = 1 ] || { echo "ipset: set $name is not created" >&2; exit 1; }
			fi
		done ;;
esac
exit 0
EOF
chmod +x "$BIN"/*

# port <ports> : один вызов ipt_port_ipset zport_tcp <ports> под текущим шеллом
port() {
  local out rc
  # защита от зависания (перевёрнутый диапазон) — где timeout есть : в busybox его нет
  local to=()
  command -v timeout >/dev/null 2>&1 && to=(timeout 30)
  out=$(cd "$REPO" && FAKE_STATE="$ST" PATH="$BIN:$PATH" "${to[@]}" "${SH[@]}" -c '. common/ipt.sh; ipt_port_ipset zport_tcp "$1"' _ "$1" 2>&1)
  rc=$?
  [ "$rc" = 0 ] && [ -z "$out" ] || fail "port $1: rc=$rc, вывод: $out"
}
setn() { [ "$(wc -l < "$ST/set.$1" | tr -d ' ')" = "$2" ] || fail "$3: в сете $1 $(( $(wc -l < "$ST/set.$1") )) элементов, ожидалось $2"; }
sethas() { grep -qx -- "$2" "$ST/set.$1" || fail "$3: в сете $1 нет элемента $2"; }

port_suite() {
  local s="$*"
  SH=($@)
  rm -rf "$ST"; mkdir -p "$ST"; : > "$ST/calls.log"
  # сета нет : как прежде - flush (мимо), create, restore ; диапазон развёрнут (7.x)
  port "80,443,50000-50099"
  need "^ipset: -q flush zport_tcp$" 1 "A $s"; need "^ipset: create zport_tcp bitmap:port range 0-65535$" 1 "A $s"
  need "^ipset: -! restore$" 1 "A $s"
  setn zport_tcp 102 "A $s"; sethas zport_tcp 50050 "A $s"
  # тот же состав : только один ipset save
  : > "$ST/calls.log"
  port "80,443,50000-50099"
  lines 1 "B $s"; need "^ipset: save zport_tcp$" 1 "B $s"; setn zport_tcp 102 "B $s"
  # порядок портов в конфиге не важен
  : > "$ST/calls.log"
  port "50000-50099,443,80"
  lines 1 "C $s"
  # дыра внутри диапазона : состав отличается, перезаливаем
  grep -vx -- 50050 "$ST/set.zport_tcp" > "$ST/set.zport_tcp.tmp" && mv -f "$ST/set.zport_tcp.tmp" "$ST/set.zport_tcp"
  : > "$ST/calls.log"
  port "80,443,50000-50099"
  need "^ipset: -! restore$" 1 "C2 $s"; setn zport_tcp 102 "C2 $s"
  # чужой элемент при том же конфиге : перезаливаем
  echo 9999 >> "$ST/set.zport_tcp"
  : > "$ST/calls.log"
  port "80,443,50000-50099"
  need "^ipset: -! restore$" 1 "C3 $s"; setn zport_tcp 102 "C3 $s"
  # другой состав : flush + restore, лишнее ушло
  : > "$ST/calls.log"
  port "80,443"
  need "^ipset: -q flush zport_tcp$" 1 "D $s"; need "^ipset: -! restore$" 1 "D $s"
  setis zport_tcp "80 443 " "D $s"
  # перевёрнутый диапазон : сравнить нельзя, перезаливаем и не зацикливаемся
  : > "$ST/calls.log"
  port "80,443,50099-50000"
  need "^ipset: -q flush zport_tcp$" 1 "Dr $s"; need "^ipset: -! restore$" 1 "Dr $s"
  # старый ipset без save : прежний flush + restore на каждом вызове
  export FAKE_IPSET_NO_SAVE=1
  : > "$ST/calls.log"
  port "80,443"; port "80,443"
  unset FAKE_IPSET_NO_SAVE
  need "^ipset: -q flush zport_tcp$" 2 "F $s"; need "^ipset: -! restore$" 2 "F $s"
  setis zport_tcp "80 443 " "F $s"
  # префикс "443" не должен принимать "4430" за "443"
  export FAKE_IPSET_NO_SAVE=1
  : > "$ST/set.zport_tcp"; printf '4430\n' > "$ST/set.zport_tcp"
  unset FAKE_IPSET_NO_SAVE
  : > "$ST/calls.log"
  port "443"
  need "^ipset: -! restore$" 1 "G $s"; setis zport_tcp "443 " "G $s"
  # ipset 6.x : диапазон одной строкой
  export FAKE_IPSET_RANGE=joined
  rm -f "$ST/set.zport_tcp"; : > "$ST/calls.log"
  port "80,443,50000-50099"
  setis zport_tcp "80 443 50000-50099 " "J $s"
  : > "$ST/calls.log"
  port "80,443,50000-50099"
  lines 1 "J $s"; setis zport_tcp "80 443 50000-50099 " "J $s"
  unset FAKE_IPSET_RANGE
  # рабочий конфиг udp-портов с лабораторной openwrt : 16 токенов, 166 элементов
  rm -f "$ST/set.zport_tcp"; : > "$ST/calls.log"
  port "443,2408,2053,2083,2087,2096,8443,51820,50000-50099,1400,3478-3481,5349,19294-19344,53"
  setn zport_tcp 166 "K $s"
  : > "$ST/calls.log"
  port "443,2408,2053,2083,2087,2096,8443,51820,50000-50099,1400,3478-3481,5349,19294-19344,53"
  lines 1 "K $s"; need "^ipset: save zport_tcp$" 1 "K $s"
  # в пределах одного запуска init сверенный сет не читается повторно :
  # три вызова (out, in, keepalive) - одна сверка
  : > "$ST/calls.log"
  out=$(cd "$REPO" && FAKE_STATE="$ST" PATH="$BIN:$PATH" "${SH[@]}" -c '. common/ipt.sh; ipt_port_ipset zport_tcp "80,443"; ipt_port_ipset zport_tcp "80,443"; ipt_port_ipset zport_tcp "80,443"' 2>&1)
  [ -z "$out" ] || fail "L $s: шум : $out"
  need "^ipset: " 3 "L $s"; setis zport_tcp "80 443 " "L $s"
  # тот же сет с другим списком портов в том же запуске - сверяется заново
  : > "$ST/calls.log"
  out=$(cd "$REPO" && FAKE_STATE="$ST" PATH="$BIN:$PATH" "${SH[@]}" -c '. common/ipt.sh; ipt_port_ipset zport_tcp "80,443"; ipt_port_ipset zport_tcp "80"' 2>&1)
  [ -z "$out" ] || fail "M $s: шум : $out"
  need "^ipset: " 4 "M $s"; setis zport_tcp "80 " "M $s"
}

# create_ipset no-update под текущим шеллом
create() {
  local out rc
  out=$(cd "$REPO" && ZAPRET_CONFIG="$TMP/config" FAKE_STATE="$ST" PATH="$BIN:$PATH" "$@" ipset/create_ipset.sh "$MODE" 2>&1)
  rc=$?
  [ "$rc" = 0 ] || fail "create_ipset $MODE $*: rc=$rc, вывод: $out"
}
create_suite() {
  local s="$*"
  SH=($@)
  printf 'FWTYPE=iptables\n' > "$TMP/config"
  MODE=no-update
  # все сеты на месте : один list -n, ни одного create
  rm -rf "$ST"; mkdir -p "$ST"; : > "$ST/calls.log"
  for n in zapret ipban nozapret zapret6 ipban6 nozapret6; do : > "$ST/set.$n"; done
  create "$@"
  need "^ipset: list -n$" 1 "H $s"; lines 1 "H $s"
  # одного нет : создаётся только он
  rm -f "$ST/set.nozapret6"; : > "$ST/calls.log"
  create "$@"
  need "^ipset: create nozapret6 hash:net hashsize 1024 maxelem 65536 family inet6$" 1 "I $s"
  need "^ipset: create " 1 "I $s"; [ -f "$ST/set.nozapret6" ] || fail "I $s: nozapret6 не создан"
  # list -n не поддержан : как прежде, create на каждый сет
  export FAKE_IPSET_NO_LIST=1
  : > "$ST/calls.log"
  create "$@"
  unset FAKE_IPSET_NO_LIST
  need "^ipset: create " 6 "J $s"; need "^ipset: flush " 0 "J $s"
  # принудительное обновление : list -n не используется
  MODE=
  : > "$ST/calls.log"
  create "$@"
  need "^ipset: list -n$" 0 "K $s"; need "^ipset: create " 6 "K $s"; need "^ipset: flush " 6 "K $s"
}

port_suite bash
port_suite sh
command -v dash >/dev/null 2>&1 && port_suite dash
create_suite bash
create_suite sh
command -v dash >/dev/null 2>&1 && create_suite dash
command -v busybox >/dev/null 2>&1 && { port_suite busybox sh; create_suite busybox sh; }
echo 'ipset smoke ok'
