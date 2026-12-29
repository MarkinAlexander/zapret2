# zapret2 fork patches : keenetic udp masquerade rule (GPL-3.0-or-later)
# Copyright (c) 2026 Alexander Markin <sashamarkin@yandex.ru>
# Developed for the zator project : https://github.com/AloofLibra/zator
#
# The fork modifications in this file are free software : you can redistribute
# them and/or modify them under the terms of the GNU General Public License as
# published by the Free Software Foundation, either version 3 of the License,
# or (at your option) any later version (SPDX : GPL-3.0-or-later).
#
# The underlying zapret2 code in this file is MIT licensed :
# Copyright (c) 2016-2026 bol-van, see docs/LICENSE.txt

set_conntrack_liberal_mode()
{
	[ -n "$SKIP_CONNTRACK_LIBERAL_MODE" ] || sysctl -w net.netfilter.nf_conntrack_tcp_be_liberal=$1
}

# fork : whole udp fakes on keenetic NDM need the masquerade by desync mark.
# only the kernel NAT translates them correctly - ip, source port and udp
# checksum in one step. fake-snat in nfqws2 rewrites ip fragments only :
# fragments never pass conntrack, no rule can translate them, but whole
# packets rewritten to the WAN address get their source port remapped by NDM
# SNAT again (own conntrack entry, reply tuple collision with the real flow)
# without an udp checksum fix - they hit the wire broken and servers drop
# them silently. verified on the wire : KN-1011 4.9-ndm-5, KN-1912 4.9-ndm-6.
# zapret2 owns this rule itself, the 10-keenetic-udp-fix custom.d file is not
# needed - common/keenetic-udp-fix-remove.sh drops the copy installers put
# there (zator's z2r.sh downloads it) together with its stale rules
keenetic_udp_masq()
{
	# $1 - 1 - add, 0 - del
	[ -x /bin/ndm ] || return 0
	# fork : the masquerade is ipv4 only, nothing to do in an ipv6 limited apply
	[ "${ZAPRET_FW_FAMILY:-}" = 6 ] && return 0
	local wan wanif rule

	# use IFACE_WAN if defined. if not - search for interfaces with default route
	wanif=${IFACE_WAN:-$(sed -nre 's/^([^\t]+)\t00000000\t[0-9A-F]{8}\t[0-9A-F]{4}\t[0-9]+\t[0-9]+\t[0-9]+\t00000000.*$/\1/p' /proc/net/route | sort -u | xargs)}
	for wan in $wanif; do
		case "$wan" in br[0-9]*) continue ;; esac	# lan bridge, never wan
		rule="-o $wan -p udp -m mark --mark $DESYNC_MARK/$DESYNC_MARK"
		ipt_print_op $1 "$rule" "keenetic udp masq"
		ipt_add_del $1 POSTROUTING -t nat $rule -j MASQUERADE
	done
}
zapret_do_firewall()
{
	linux_fwtype

	[ "$1" = 1 -a -n "$INIT_FW_PRE_UP_HOOK" ] && $INIT_FW_PRE_UP_HOOK
	[ "$1" = 0 -a -n "$INIT_FW_PRE_DOWN_HOOK" ] && $INIT_FW_PRE_DOWN_HOOK

	case "$FWTYPE" in
		iptables)
			zapret_do_firewall_ipt "$@"
			;;
		nftables)
			zapret_do_firewall_nft "$@"
			;;
	esac

	# russian DPI sends RST,ACK with wrong ACK.
	# this is sometimes treated by conntrack as invalid and connbytes fw rules do not pass RST packet to nfqws.
	# switch on liberal mode on zapret firewall start and switch off on zapret firewall stop
	# this is only required for processing incoming bad RSTs. incoming rules are only applied in autohostlist mode
	# calling this after firewall because conntrack module can be not loaded before applying conntrack firewall rules
	[ "$MODE_FILTER" = "autohostlist" ] && set_conntrack_liberal_mode $1

	[ "$1" = 1 -a -n "$INIT_FW_POST_UP_HOOK" ] && $INIT_FW_POST_UP_HOOK
	[ "$1" = 0 -a -n "$INIT_FW_POST_DOWN_HOOK" ] && $INIT_FW_POST_DOWN_HOOK

	return 0
}
zapret_apply_firewall()
{
	zapret_do_firewall 1 "$@"

	# fork : builds with --fake-snat do not need the 10-keenetic-udp-fix
	# custom.d file - drop it with its stale rules, then bring our own rule.
	# a family limited apply (ZAPRET_FW_FAMILY=4|6, the ndm hook repair)
	# skips the cleanup : it is a one time ipv4 nat job with a dozen processes
	case "${ZAPRET_FW_FAMILY:-}" in 4|6) fw_family_limited=1 ;; *) fw_family_limited= ;; esac
	if [ -z "$fw_family_limited" ] && [ "$FWTYPE" = iptables ] && [ -n "$ZAPRET_BASE" ] && [ -f "$ZAPRET_BASE/common/keenetic-udp-fix-remove.sh" ]; then
		ZAPRET_BASE="$ZAPRET_BASE" DESYNC_MARK="$DESYNC_MARK" sh "$ZAPRET_BASE/common/keenetic-udp-fix-remove.sh"
	fi

	keenetic_udp_masq 1

	return 0
}
zapret_unapply_firewall()
{
	zapret_do_firewall 0 "$@"
	keenetic_udp_masq 0

	return 0
}
