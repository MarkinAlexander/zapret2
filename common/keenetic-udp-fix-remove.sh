#!/bin/sh

# zapret2 fork patches : keenetic-udp-fix-remove
# Copyright (c) 2026 Alexander Markin <sashamarkin@yandex.ru>
# Developed for the zator project : https://github.com/AloofLibra/zator
#
# The fork modifications in this file are free software : you can redistribute
# them and modify them under the terms of the GNU General Public License as
# published by the Free Software Foundation, either version 3 of the License,
# or (at your option) any later version (SPDX : GPL-3.0-or-later).
#
# This file is new in the fork. It contains no code of the zapret2 project
# (MIT, Copyright (c) 2016-2026 bol-van, see docs/LICENSE.txt).

# nfqws2 builds with --fake-snat rewrite the source address of generated
# packets themselves. the masquerade rule of the custom example
# 10-keenetic-udp-fix only duplicates it and must not act with them.
# the script removes the example from the active custom.d and deletes its
# rules from nat POSTROUTING. the init script deletes rules of a custom script
# only through the script itself, and the file is usually already gone
# together with the old tree, so without this cleanup the rule stays in the
# kernel until reboot.
# nothing is done unless all of these hold :
#   - keenetic ndm firmware
#   - the installed nfqws2 knows --fake-snat and it is not disabled in config
#   - the file or its rule is still there
# zapret2 runs the script after the firewall is applied (common/linux_fw.sh)
# and during installation (install_easy.sh). it is safe to run it by hand :
#   sh common/keenetic-udp-fix-remove.sh

SCRIPT="$(readlink -f "$0")"
EXEDIR="$(dirname "$SCRIPT")"
ZAPRET_BASE=${ZAPRET_BASE:-$(readlink -f "$EXEDIR/..")}
CONFIG="${ZAPRET_CONFIG:-$ZAPRET_BASE/config}"
NAME=10-keenetic-udp-fix

# not a keenetic
[ -x /bin/ndm ] || exit 0

# IFACE_WAN : on keenetic any brX is a lan bridge, never a wan port. wan
# detectors sometimes list them next to the real ports - the mark masquerade
# then also hooks the lan side and client-bound generated packets get
# masqueraded to the bridge address. drop brX tokens wherever they appear
# (start, middle, end), keep everything else. the line is left untouched
# when nothing would remain
if [ -f "$CONFIG" ] && grep -q '^IFACE_WAN=' "$CONFIG" 2>/dev/null; then
	val="$(sed -n 's/^IFACE_WAN="\{0,1\}\([^"]*\)"\{0,1\}$/\1/p' "$CONFIG" | head -n 1)"
	cleaned=""
	keep=0
	for IF in $val; do
		case "$IF" in
			br[0-9]*) ;;
			*) cleaned="${cleaned:+$cleaned }$IF"; keep=$((keep+1)) ;;
		esac
	done
	if [ "$keep" -gt 0 ] && [ "$cleaned" != "$val" ]; then
		sed -i "s|^IFACE_WAN=.*|IFACE_WAN=\"$cleaned\"|" "$CONFIG" && \
			echo "keenetic-udp-fix-remove: IFACE_WAN cleaned: [$val] -> [$cleaned]"
	fi
fi

# a build without --fake-snat still needs the udp fix
NFQWS2="${NFQWS2:-$ZAPRET_BASE/nfq2/nfqws2}"
[ -x "$NFQWS2" ] && "$NFQWS2" --help 2>&1 | grep -q -- '--fake-snat' || exit 0

# explicitly disabled - the udp fix is needed again
[ -f "$CONFIG" ] && grep -q -- '--fake-snat=0' "$CONFIG" && exit 0

# active custom.d of both linux init variants
RW="${ZAPRET_RW:-$ZAPRET_BASE}"
for dir in "$ZAPRET_BASE/init.d/sysv/custom.d" "$ZAPRET_BASE/init.d/openwrt/custom.d" \
	"$RW/init.d/sysv/custom.d" "$RW/init.d/openwrt/custom.d" "${CUSTOM_DIR:+$CUSTOM_DIR/custom.d}"; do
	[ -f "$dir/$NAME" ] && rm -f "$dir/$NAME" && echo "keenetic-udp-fix-remove: removed $dir/$NAME"
done

# the rule is matched by iptables itself, any spelling of the mark in config works
MARK="${DESYNC_MARK:-$(sed -n 's/^[[:space:]]*DESYNC_MARK[[:space:]]*=[[:space:]]*//p' "$CONFIG" 2>/dev/null | head -n 1 | sed 's/[[:space:]]*#.*$//; s/[[:space:]]*$//')}"
[ -n "$MARK" ] || MARK=0x40000000
command -v iptables >/dev/null 2>&1 || exit 0

# wan interfaces of the masquerade rules that look like the udp fix
IFACES="$(iptables -w -t nat -S POSTROUTING 2>/dev/null | sed -nE 's/^-A POSTROUTING -o ([^ ]+) -p udp( -m udp)? -m mark --mark [^ ]+ -j MASQUERADE$/\1/p' | sort -u)"
for wan in $IFACES; do
	RULE="-o $wan -p udp -m mark --mark $MARK/$MARK -j MASQUERADE"
	# all copies, not only the first one
	while iptables -w -t nat -C POSTROUTING $RULE 2>/dev/null; do
		iptables -w -t nat -D POSTROUTING $RULE 2>/dev/null || break
		echo "keenetic-udp-fix-remove: deleted nat POSTROUTING rule $RULE"
	done
done
exit 0
