# zapret2 fork patches : iptables xtables-lock wait (GPL-3.0-or-later)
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

ipt_connbytes="-m connbytes --connbytes-dir=original --connbytes-mode=packets --connbytes"
IPSET_EXCLUDE="-m set ! --match-set nozapret"
IPSET_EXCLUDE6="-m set ! --match-set nozapret6"
IPSET_PORTS_NAME=zport

# fork : every wrapper waits for xtables-lock. without the wait a busy lock
# (another tool restoring its own rules in the same second - keenetic ndm
# rebuilds with wireguard / magitrickle churn) makes iptables fail at once
# and silently, and the rule is lost until the next apply. detected once per
# init run, per family : "iptables -w 5 -L -n" works -> -w 5 ; else bare -w
# -> -w (entware iptables 1.4.21 takes -w only without seconds and then
# waits forever) ; else nothing. a stuck lock holder is rare, a lost rule
# costs a support case
IPT_WAIT=
IPT6_WAIT=
ipt_wait_detect()
{
	[ -n "$IPT_WAIT_DONE" ] && return
	IPT_WAIT_DONE=1
	iptables -w 5 -L -n >/dev/null 2>/dev/null && IPT_WAIT="-w 5" && return
	iptables -w -L -n >/dev/null 2>/dev/null && IPT_WAIT="-w"
	return 0
}
ipt6_wait_detect()
{
	[ -n "$IPT6_WAIT_DONE" ] && return
	IPT6_WAIT_DONE=1
	ip6tables -w 5 -L -n >/dev/null 2>/dev/null && IPT6_WAIT="-w 5" && return
	ip6tables -w -L -n >/dev/null 2>/dev/null && IPT6_WAIT="-w"
	return 0
}

# fork : family limited firewall apply. ZAPRET_FW_FAMILY=4|6 makes the
# iptables apply touch one family only (start-fw4 / start-fw6 in the sysv
# init) : the keenetic ndm hook restores just the family whose rules were
# lost. anything else, including empty, means both families as before.
# port sets are shared by both families and are made once
fw_family_skipped()
{
	# $1 - family of the caller : 4|6
	case "${ZAPRET_FW_FAMILY:-}" in
		4|6) [ "$ZAPRET_FW_FAMILY" != "$1" ] ;;
		*) return 1 ;;
	esac
}

ipt()
{
	ipt_wait_detect
	iptables $IPT_WAIT $FW_EXTRA_PRE -C "$@" $FW_EXTRA_POST >/dev/null 2>/dev/null || iptables $IPT_WAIT $FW_EXTRA_PRE -I "$@" $FW_EXTRA_POST
}
ipta()
{
	ipt_wait_detect
	iptables $IPT_WAIT $FW_EXTRA_PRE -C "$@" $FW_EXTRA_POST >/dev/null 2>/dev/null || iptables $IPT_WAIT $FW_EXTRA_PRE -A "$@" $FW_EXTRA_POST
}
ipt_del()
{
	ipt_wait_detect
	iptables $IPT_WAIT $FW_EXTRA_PRE -C "$@" $FW_EXTRA_POST >/dev/null 2>/dev/null && iptables $IPT_WAIT $FW_EXTRA_PRE -D "$@" $FW_EXTRA_POST
}
ipt_add_del()
{
	on_off_function ipt ipt_del "$@"
}
ipta_add_del()
{
	on_off_function ipta ipt_del "$@"
}
ipt6()
{
	ipt6_wait_detect
	ip6tables $IPT6_WAIT -C "$@" >/dev/null 2>/dev/null || ip6tables $IPT6_WAIT -I "$@"
}
ipt6a()
{
	ipt6_wait_detect
	ip6tables $IPT6_WAIT -C "$@" >/dev/null 2>/dev/null || ip6tables $IPT6_WAIT -A "$@"
}
ipt6_del()
{
	ipt6_wait_detect
	ip6tables $IPT6_WAIT -C "$@" >/dev/null 2>/dev/null && ip6tables $IPT6_WAIT -D "$@"
}
ipt6_add_del()
{
	on_off_function ipt6 ipt6_del "$@"
}
ipt6a_add_del()
{
	on_off_function ipt6a ipt6_del "$@"
}

is_ipt_flow_offload_avail()
{
	# $1 = '' for ipv4, '6' for ipv6
	grep -q FLOWOFFLOAD 2>/dev/null /proc/net/ip$1_tables_targets
}

filter_apply_ipset_target4()
{
	# $1 - var name of ipv4 iptables filter
	if [ "$MODE_FILTER" = "ipset" ]; then
		eval $1="\"\$$1 -m set --match-set zapret dst\""
	fi
}
filter_apply_ipset_target6()
{
	# $1 - var name of ipv6 iptables filter
	if [ "$MODE_FILTER" = "ipset" ]; then
		eval $1="\"\$$1 -m set --match-set zapret6 dst\""
	fi
}
filter_apply_ipset_target()
{
	# $1 - var name of ipv4 iptables filter
	# $2 - var name of ipv6 iptables filter
	filter_apply_ipset_target4 $1
	filter_apply_ipset_target6 $2
}

reverse_nfqws_rule_stream()
{
	sed -e 's/-o /-i /g' -e 's/--dport /--sport /g' -e 's/--dports /--sports /g' -e 's/ dst$/ src/' -e 's/ dst / src /g' -e 's/--connbytes-dir=original/--connbytes-dir=reply/g' -e "s/-m mark ! --mark $DESYNC_MARK\/$DESYNC_MARK//g"
}
reverse_nfqws_rule()
{
	echo "$@" | reverse_nfqws_rule_stream
}

ipt_mark_filter()
{
	[ -n "$FILTER_MARK" ] && echo "-m mark --mark $FILTER_MARK/$FILTER_MARK"
}

ipt_print_op()
{
	if [ "$1" = "1" ]; then
		echo "Inserting ip$4tables rule for $3 : $2"
	else
		echo "Deleting ip$4tables rule for $3 : $2"
	fi
}



_fw_nfqws_post4()
{
	# $1 - 1 - add, 0 - del
	# $2 - iptable filter for ipv4
	# $3 - queue number
	# $4 - wan interface names space separated
	fw_family_skipped 4 && return 0
	[ "$DISABLE_IPV4" = "1" -o -z "$2" ] || {
		local i

		ipt_print_op $1 "$2" "nfqws postrouting (qnum $3)"

		rule="$(ipt_mark_filter) -m mark ! --mark $DESYNC_MARK/$DESYNC_MARK $2 $IPSET_EXCLUDE dst -j NFQUEUE --queue-num $3 --queue-bypass"
		if [ -n "$4" ] ; then
			for i in $4; do
				ipt_add_del $1 POSTROUTING -t mangle -o $i $rule
			done
		else
			ipt_add_del $1 POSTROUTING -t mangle $rule
		fi
	}
}
_fw_nfqws_post6()
{
	# $1 - 1 - add, 0 - del
	# $2 - iptable filter for ipv6
	# $3 - queue number
	# $4 - wan interface names space separated
	fw_family_skipped 6 && return 0
	[ "$DISABLE_IPV6" = "1" -o -z "$2" ] || {
		local i

		ipt_print_op $1 "$2" "nfqws postrouting (qnum $3)" 6

		rule="$(ipt_mark_filter) -m mark ! --mark $DESYNC_MARK/$DESYNC_MARK $2 $IPSET_EXCLUDE6 dst -j NFQUEUE --queue-num $3 --queue-bypass"
		if [ -n "$4" ] ; then
			for i in $4; do
				ipt6_add_del $1 POSTROUTING -t mangle -o $i $rule
			done
		else
			ipt6_add_del $1 POSTROUTING -t mangle $rule
		fi
	}
}
fw_nfqws_post()
{
	# $1 - 1 - add, 0 - del
	# $2 - iptable filter for ipv4
	# $3 - iptable filter for ipv6
	# $4 - queue number
	fw_nfqws_post4 $1 "$2" $4
	fw_nfqws_post6 $1 "$3" $4
}

_fw_nfqws_pre4()
{
	# $1 - 1 - add, 0 - del
	# $2 - iptable filter for ipv4
	# $3 - queue number
	# $4 - wan interface names space separated
	fw_family_skipped 4 && return 0
	[ "$DISABLE_IPV4" = "1" -o -z "$2" ] || {
		local i

		ipt_print_op $1 "$2" "nfqws input+forward (qnum $3)"

		rule="$2 $IPSET_EXCLUDE src -j NFQUEUE --queue-num $3 --queue-bypass"
		if [ -n "$4" ] ; then
			for i in $4; do
				# iptables PREROUTING chain is before NAT. not possible to have DNATed ip's there
				ipt_add_del $1 INPUT -t mangle -i $i $rule
				ipt_add_del $1 FORWARD -t mangle -i $i $rule
			done
		else
			ipt_add_del $1 INPUT -t mangle $rule
			ipt_add_del $1 FORWARD -t mangle $rule
		fi
	}
}
_fw_nfqws_pre6()
{
	# $1 - 1 - add, 0 - del
	# $2 - iptable filter for ipv6
	# $3 - queue number
	# $4 - wan interface names space separated
	fw_family_skipped 6 && return 0
	[ "$DISABLE_IPV6" = "1" -o -z "$2" ] || {
		local i

		ipt_print_op $1 "$2" "nfqws input+forward (qnum $3)" 6

		rule="$2 $IPSET_EXCLUDE6 src -j NFQUEUE --queue-num $3 --queue-bypass"
		if [ -n "$4" ] ; then
			for i in $4; do
				# iptables PREROUTING chain is before NAT. not possible to have DNATed ip's there
				ipt6_add_del $1 INPUT -t mangle -i $i $rule
				ipt6_add_del $1 FORWARD -t mangle -i $i $rule
			done
		else
			ipt6_add_del $1 INPUT -t mangle $rule
			ipt6_add_del $1 FORWARD -t mangle $rule
		fi
	}
}
fw_nfqws_pre()
{
	# $1 - 1 - add, 0 - del
	# $2 - iptable filter for ipv4
	# $3 - iptable filter for ipv6
	# $4 - queue number
	fw_nfqws_pre4 $1 "$2" $4
	fw_nfqws_pre6 $1 "$3" $4
}


fw_reverse_nfqws_rule4()
{
	# fork : skip the sed of the reverse before the family guard does it anyway
	fw_family_skipped 4 && return 0
	fw_nfqws_pre4 $1 "$(reverse_nfqws_rule "$2")" $3
}
fw_reverse_nfqws_rule6()
{
	fw_family_skipped 6 && return 0
	fw_nfqws_pre6 $1 "$(reverse_nfqws_rule "$2")" $3
}
fw_reverse_nfqws_rule()
{
	# ensure that modes relying on incoming traffic work
	# $1 - 1 - add, 0 - del
	# $2 - rule4
	# $3 - rule6
	# $4 - queue number
	fw_reverse_nfqws_rule4 $1 "$2" $4
	fw_reverse_nfqws_rule6 $1 "$3" $4
}

ipt_port_ipset()
{
	# $1 - ipset name
	# $2 - ports
	# fork : flush and restore only when the set content differs (one
	# "ipset save" against the expected add lines). upstream flushed and
	# refilled every port set on every apply : five processes per call,
	# three calls per set (out, in and keepalive share it), and a short
	# window with an empty set, during which packets to the port bypassed
	# NFQUEUE. no set or no "save" - as before
	#
	# ranges : ipset 7.x keeps a bitmap:port range as separate elements
	# (50000-50099 = 100 add lines, seen on openwrt with ipset 7.21), 6.x
	# keeps it as one element. a range is first looked up as one line, then
	# expanded port by port
	#
	# a set verified or refilled in this init run is not looked at again :
	# out, in and keepalive share one set, three calls per set
	case " ${IPT_PORT_IPSET_DONE:-} " in
		*" $1=$2 "*) return 0 ;;
	esac
	local name="$1" ports="$2" saved line port start end member n m differs oldifs="$IFS"
	n=0
	m=0
	differs=0
	if saved="$(ipset save "$name" 2>/dev/null)"; then
		member=
		# the order of add lines in save is not guaranteed : compare as sets
		IFS='
'
		for line in $saved; do
			case "$line" in
				"add $name "*)
					# count ports, not lines : a range line (6.x) is worth its length
					port=${line#add "$name" }
					start=${port%-*}
					end=${port#*-}
					case "$start$end" in
						*[!0-9]*) n=$((n + 1)) ;;
						*) [ "$start" -le "$end" ] && n=$((n + end - start + 1)) || n=$((n + 1)) ;;
					esac
					member="$member|$line|"
					;;
			esac
		done
		IFS=,
		for port in $ports; do
			start=${port%-*}
			end=${port#*-}
			# not a port or range, or reversed : cannot compare, refill
			case "$start$end" in *[!0-9]*) differs=1; continue ;; esac
			[ "$start" -le "$end" ] || { differs=1; continue; }
			# one line for the whole range (6.x) or a single port
			case "$member" in
				*"|add $name $port|"*)
					m=$((m + end - start + 1))
					continue
					;;
			esac
			port=$start
			while :; do
				m=$((m + 1))
				case "$member" in
					*"|add $name $port|"*) ;;
					*) differs=1 ;;
				esac
				[ "$port" = "$end" ] && break
				port=$((port + 1))
			done
		done
		IFS="$oldifs"
		[ "$n" = "$m" ] || differs=1
		[ "$differs" = 1 ] || { IPT_PORT_IPSET_DONE="$IPT_PORT_IPSET_DONE $name=$ports"; return 0; }
		ipset -q flush "$name"
	else
		ipset -q flush "$name" || ipset create "$name" bitmap:port range 0-65535 || return
	fi
	echo "$ports" | tr ',' '\n' | sed -nEe "s/^.+$/add $name &/p" | ipset -! restore
	IPT_PORT_IPSET_DONE="$IPT_PORT_IPSET_DONE $name=$ports"
}

ipt_first_packets()
{
	# $1 - packet count
	[ -n "$1" -a "$1" != keepalive ] && [ "$1" -ge 1 ] && echo "$ipt_connbytes 1:$1"
}
ipt_do_nfqws_in_out()
{
	# $1 - 1 - add, 0 - del
	# $2 - tcp,udp
	# $3 - ports
	# $4 - PKT. special value : 'keepalive'
	# $5 - 1 - out, 0 - in
	# $6 - ipset base name
	local f f4 f6 first_packets_only ipset
	[ -n "$3" ] || return
	ipset="${6}_$2"
	[ "$4" = keepalive ] && ipset="${ipset}_k"
	[ "$1" = 1 ] && ipt_port_ipset $ipset "$3"
	[ -n "$4" -a "$4" != 0 ] &&
	{
		first_packets_only="$(ipt_first_packets $4)"
		f4="-p $2 -m set --match-set $ipset"
		if [ "$5" = 1 ]; then
			f4="$f4 dst"
			f=fw_nfqws_post
		else
			f4="$f4 src"
			f=fw_reverse_nfqws_rule
		fi
		f4="$f4 $first_packets_only"
		f6=$f4
		filter_apply_ipset_target f4 f6
		$f $1 "$f4" "$f6" $QNUM
	}
	[ "$1" = 1 ] || ipset -q destroy $ipset
}

zapret_do_firewall_standard_nfqws_rules_ipt()
{
	# $1 - 1 - add, 0 - del

	[ "$NFQWS2_ENABLE" = 1 ] && {
		ipt_do_nfqws_in_out $1 tcp "$NFQWS2_PORTS_TCP" "$NFQWS2_TCP_PKT_OUT" 1 $IPSET_PORTS_NAME
		ipt_do_nfqws_in_out $1 tcp "$NFQWS2_PORTS_TCP" "$NFQWS2_TCP_PKT_IN" 0 $IPSET_PORTS_NAME
		ipt_do_nfqws_in_out $1 tcp "$NFQWS2_PORTS_TCP_KEEPALIVE" keepalive 1 $IPSET_PORTS_NAME
		ipt_do_nfqws_in_out $1 udp "$NFQWS2_PORTS_UDP" "$NFQWS2_UDP_PKT_OUT" 1 $IPSET_PORTS_NAME
		ipt_do_nfqws_in_out $1 udp "$NFQWS2_PORTS_UDP" "$NFQWS2_UDP_PKT_IN" 0 $IPSET_PORTS_NAME
		ipt_do_nfqws_in_out $1 udp "$NFQWS2_PORTS_UDP_KEEPALIVE" keepalive 1 $IPSET_PORTS_NAME
	}
}
zapret_do_firewall_standard_rules_ipt()
{
	# $1 - 1 - add, 0 - del

	zapret_do_firewall_standard_nfqws_rules_ipt $1
}

zapret_do_firewall_rules_ipt()
{
	# $1 - 1 - add, 0 - del

	zapret_do_firewall_standard_rules_ipt $1
	custom_runner zapret_custom_firewall $1
	zapret_do_icmp_filter $1
}

zapret_do_icmp_filter()
{
	# $1 - 1 - add, 0 - del

	local FW_EXTRA_PRE= FW_EXTRA_POST=

	[ "$FILTER_TTL_EXPIRED_ICMP" = 1 ] && {
		[ "$DISABLE_IPV4" = 1 ] || fw_family_skipped 4 || {
			ipt_add_del $1 POSTROUTING -t mangle -m mark --mark $DESYNC_MARK/$DESYNC_MARK -j CONNMARK --or-mark $DESYNC_MARK
			ipt_add_del $1 INPUT -p icmp -m icmp --icmp-type time-exceeded -m connmark --mark $DESYNC_MARK/$DESYNC_MARK -j DROP
			ipt_add_del $1 FORWARD -p icmp -m icmp --icmp-type time-exceeded -m connmark --mark $DESYNC_MARK/$DESYNC_MARK -j DROP
		}
		[ "$DISABLE_IPV6" = 1 ] || fw_family_skipped 6 || {
			ipt6_add_del $1 POSTROUTING -t mangle -m mark --mark $DESYNC_MARK/$DESYNC_MARK -j CONNMARK --or-mark $DESYNC_MARK
			ipt6_add_del $1 INPUT -p icmpv6 -m icmp6 --icmpv6-type time-exceeded -m connmark --mark $DESYNC_MARK/$DESYNC_MARK -j DROP
			ipt6_add_del $1 FORWARD -p icmpv6 -m icmp6 --icmpv6-type time-exceeded -m connmark --mark $DESYNC_MARK/$DESYNC_MARK -j DROP
		}
	}
}

zapret_do_firewall_ipt()
{
	# $1 - 1 - add, 0 - del

	if [ "$1" = 1 ]; then
		echo Applying iptables
	else
		echo Clearing iptables
	fi

	# always create ipsets. ip_exclude ipset is required
	# fork : a family limited apply (the keenetic ndm hook repair) relies on
	# the sets of the last full apply - ipsets survive firewall rebuilds,
	# and the hook's repair should not pay for the check
	case "${ZAPRET_FW_FAMILY:-}" in
		4|6) ;;
		*) [ "$1" = 1 ] && create_ipset no-update ;;
	esac

	zapret_do_firewall_rules_ipt "$@"

	if [ "$1" = 1 ] ; then
		existf flow_offloading_exempt && flow_offloading_exempt
	else
		existf flow_offloading_unexempt && flow_offloading_unexempt
	fi

	return 0
}
