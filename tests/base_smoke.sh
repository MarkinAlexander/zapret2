#!/usr/bin/env bash
# Smoke : contains() в common/base.sh линейный и с той же семантикой (fork).
#
# Подмешивает common/base.sh и проверяет : совпадение в начале, середине и
# конце; нет совпадения; пустая подстрока = «не содержит» (как у upstream);
# символы глоббинга в подстроке буквальны; большая строка (размер рабочего
# конфига) с совпадением в конце находится быстро. Прогоняется под bash, sh,
# dash (строгий POSIX) и busybox sh - если есть.
set -u
REPO=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
fail() { printf 'FAIL: %s\n' "$1" >&2; exit 1; }

HARNESS=$(mktemp)
trap 'rm -f "$HARNESS"' EXIT
cat > "$HARNESS" <<'EOF'
REPO=${HARNESS_REPO:?}
. "$REPO/common/base.sh"
yes ' --lua-desync=fake,split2-0,multisplit-1,fooling=md5sig,wndsize=1:1' | head -n 400 > "$HARNESS.big"
big="$(cat "$HARNESS.big") --ipset=/opt/zapret2/ipset/zapret"
rm -f "$HARNESS.big"
t() { contains "$1" "$2"; }
t "abc" "abc" || exit 1
t "abc" "ab" || exit 2
t "abc" "bc" || exit 3
t "abc" "b" || exit 4
t "abc" "d" && exit 5
t "abc" "" && exit 6
t "" "" && exit 7
# символы глоббинга в подстроке буквальны, а не шаблон
t "a*c" "*" || exit 8
t "abc" "*" && exit 9
t "a?c" "?" || exit 10
t "a[b]c" "[b]" || exit 11
t "abc" "?" && exit 12
t "abc" "[b]" && exit 16
t "$big" "--lua-desync=fake" || exit 13
t "$big" "--ipset=/opt/zapret2/ipset/zapret" || exit 14
t "$big" "--ipset=/opt/zapret2/ipset/nozapret" && exit 15
exit 0
EOF

for sh in bash sh; do
  out=$(HARNESS_REPO="$REPO" "$sh" "$HARNESS" 2>&1); rc=$?
  [ "$rc" = 0 ] && [ -z "$out" ] || fail "$sh: rc=$rc, вывод: $out"
done
if command -v dash >/dev/null 2>&1; then
  out=$(HARNESS_REPO="$REPO" dash "$HARNESS" 2>&1); rc=$?
  [ "$rc" = 0 ] && [ -z "$out" ] || fail "dash: rc=$rc, вывод: $out"
fi
if command -v busybox >/dev/null 2>&1; then
  out=$(HARNESS_REPO="$REPO" busybox sh "$HARNESS" 2>&1); rc=$?
  [ "$rc" = 0 ] && [ -z "$out" ] || fail "busybox sh: rc=$rc, вывод: $out"
fi
echo 'base smoke ok'
