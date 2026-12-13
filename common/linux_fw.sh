# zapret2 fork patches : keenetic-udp-fix-remove launch (GPL-3.0-or-later)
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

	# fork : builds with --fake-snat do not need 10-keenetic-udp-fix. its rule
	# appears here again if the file is still in custom.d, so clean up after apply
	[ "$FWTYPE" = iptables ] && [ -n "$ZAPRET_BASE" ] && [ -f "$ZAPRET_BASE/common/keenetic-udp-fix-remove.sh" ] && \
		ZAPRET_BASE="$ZAPRET_BASE" DESYNC_MARK="$DESYNC_MARK" sh "$ZAPRET_BASE/common/keenetic-udp-fix-remove.sh"

	return 0
}
zapret_unapply_firewall()
{
	zapret_do_firewall 0 "$@"
}
