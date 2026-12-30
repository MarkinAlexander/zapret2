# zapret2 fork patches

Fork of [bol-van/zapret2](https://github.com/bol-van/zapret2) maintained for the
[zator](https://github.com/AloofLibra/zator) project.

## Copyright and licensing

The underlying zapret2 code is MIT licensed, Copyright (c) 2016-2026 bol-van
(see [LICENSE.txt](LICENSE.txt)).

The fork modifications listed below are Copyright (c) 2026
Alexander Markin <sashamarkin@yandex.ru> and are licensed under the
**GNU General Public License version 3 or later (GPL-3.0-or-later)**.
They were developed for the [zator](https://github.com/AloofLibra/zator)
project. Files carrying modifications are marked with a copyright header
at the top of the file.

If you incorporate these modifications into your build you must comply with
the GPL-3.0-or-later terms for the modified code and keep the original MIT
notice for the underlying zapret2 code.

## Patch history

* **fake-snat — keenetic NDM NAT fix (IP fragments)**
  keenetic NDM does not NAT locally generated IP fragments : conntrack creates
  no entries for them, so ipfrag strategies silently died at BCP38-filtering
  ISPs, and no masquerade rule can save them (no conntrack - no NAT). nfqws2
  rewrites the source IPv4 of raw-sent **fragments** (fragmented UDP and TCP)
  to the IPv4 address of the outgoing interface. Incremental (RFC 1624)
  checksum updates preserve badsum and ipfrag semantics. Enabled
  automatically on keenetic NDM kernels, `--fake-snat[=0|1|auto]` overrides.
* **hardware fastpath TLS reasm fix** — `nfq2: fix TLS reasm desync on
  hardware fastpath routers`, `nfq2: autodetect hw fastpath for TLS reasm`
* **nfqws2: do not load hostlists/ipsets contents in --dry-run**
* **init : iptables wrappers wait for xtables-lock** — `common/ipt.sh` :
  every `iptables` / `ip6tables` call of the init waits for the lock instead
  of failing at once (see the section below)
* **init : unchanged ipsets are not redone on every apply** — `ipt_port_ipset`
  in `common/ipt.sh`, `create_ipset.sh` in `no-update` mode
* **init : linear `contains()`** — `common/base.sh` : `case` instead of the
  quadratic `${1#*$2}`
* **init : family limited apply and a zator-ready sysv init** —
  `ZAPRET_FW_FAMILY=4|6`, `start-fw4` / `start-fw6`, `Z2R_INIT_API`,
  `ZAPRET2_FW_FAMILY_API` (see the section below)
* **systemd unit that keeps the daemons alive** — `init.d/systemd/zapret2.service` :
  `Type=oneshot` + `RemainAfterExit=yes` instead of upstream's `Type=forking` +
  `GuessMainPID=no`, no start timeout (see the section below)

## keenetic : udp masquerade rule is managed by zapret2

Whole (unfragmented) UDP fakes need the masquerade by desync mark - only the
kernel NAT translates them correctly (ip, source port and UDP checksum in
one step). zapret2 owns this rule itself : `keenetic_udp_masq()` in
`common/linux_fw.sh` adds `-t nat POSTROUTING -o <wan> -p udp -m mark --mark
$DESYNC_MARK/$DESYNC_MARK -j MASQUERADE` on every firewall apply and removes
it on unapply (WAN interfaces come from `IFACE_WAN`, or autodetected from
the default routes). Only active on keenetic ndm firmware.

The `10-keenetic-udp-fix` custom.d file is not needed and not shipped :
installers keep putting it into the active `custom.d` (zator's `z2r.sh`
downloads it from upstream), and `common/keenetic-udp-fix-remove.sh` -
run by zapret2 after every firewall apply - drops that copy together with
its stale rules before `keenetic_udp_masq` brings the rule back. The ndm
netfilter hook re-applies the firewall on every fw event, so the rule
survives firmware rebuilds.

Why fake-snat must not touch whole packets :

* whole UDP rewritten by fake-snat leaves with a WAN source; NDM then SNATs
  it again (own conntrack entry, reply-tuple collision with the real flow,
  source port remap) **without fixing the UDP checksum** - the packet hits
  the wire with an invalid checksum and servers drop it silently. Verified
  on the wire on KN-1011 (4.9-ndm-5) and KN-1912 (4.9-ndm-6): nearly every
  generated whole-UDP packet broken; zero broken through the masquerade
  rule;
* whole TCP goes through the flow conntrack; rewriting it also delivers
  out-of-band whole-packet injections (rst guards) the ISP used to drop.

Fragments never pass conntrack/NAT, so no port remap follows the fake-snat
rewrite - fragments reach the wire exactly as built.

## init : iptables wrappers wait for xtables-lock

`common/ipt.sh` wraps every `iptables` / `ip6tables` call of the init
(`ipt`, `ipta`, `ipt_del`, `ipt6`, `ipt6a`, `ipt6_del`). Upstream calls the
binary bare : when the lock is held by another tool restoring its own rules
in the same second (keenetic ndm rebuilds the firewall on every WireGuard or
policy event, magitrickle / mawg re-add their chains through
`iptables-restore --noflush`), iptables fails at once and the rule is
silently lost until the next full apply. On a live keenetic two IPv4 TCP
rules went missing this way and the daemon kept running "fine" with half of
the traffic undesynced.

The wait option is detected once per init run, per family :

* `iptables -w 5 -L -n` works -> `-w 5` (iptables 1.8.x) ;
* else bare `-w` -> `-w` : entware iptables 1.4.21 accepts `-w` only
  without seconds and then waits forever ;
* else nothing, as before.

A stuck lock holder is rare; a lost rule costs a support case. The option
is independent of `FW_EXTRA_PRE` (user extras keep their place right after
it). Covered by `tests/ipt_lock_smoke.sh` under bash, sh, dash and busybox
sh with fake iptables of all three generations and a held lock.

## init : unchanged ipsets are not redone on every apply

* `ipt_port_ipset` (`common/ipt.sh`) flushed and refilled every port set on
  every apply : five processes per call, three calls per set (out, in and
  keepalive share `zport_tcp` / `zport_udp`), and a short window with an
  empty set during which packets to the port bypassed NFQUEUE. Now one
  `ipset save <set>` is compared with the expected `add` lines as a set
  (order free, prefix safe : `443` does not match `4430`); flush + restore
  only when the content differs. No set or no `save` : the old path.
* `create_ipset.sh no-update` created missing sets by letting `ipset create`
  fail once per set (six calls per apply). The existing set names are now
  taken with one `ipset list -n` ; missing sets are created and filled as
  before. No `list -n` : the old path. Forced updates are untouched.

Together with the lock wait this is what makes a repeated `start-fw` cheap
enough to be the ndm hook's repair action. Covered by `tests/ipset_smoke.sh`
under bash, sh, dash and busybox sh with a fake `ipset`.

## init : linear `contains()`

`contains()` in `common/base.sh` used `${1#*$2}` : busybox sh matches the
pattern char by char, so on mipsel a restart spent ~95 s comparing the
37 KB daemon argument string. The `case` variant is linear. Semantics are
kept : an empty second argument is "not contains"; glob characters in the
needle are literal (the zator sysv overlay has run this variant on keenetic
for a long time). Covered by `tests/base_smoke.sh`.

## init : family limited apply and a zator-ready sysv init

**Family limited apply.** `ZAPRET_FW_FAMILY=4` or `6` in the environment
makes the iptables apply touch one family only : NFQUEUE rules of
`_fw_nfqws_post/pre4|6`, the CONNMARK and ICMP DROP rules of
`zapret_do_icmp_filter`, and the keenetic udp masquerade (ipv4 only).
Port sets are shared and made once, `create_ipset no-update` runs as usual,
the `10-keenetic-udp-fix` cleanup (a one time ipv4 nat job with a dozen
processes) is skipped in a limited apply. Empty or unknown value : both
families, as before. The sysv init exposes it as `start-fw4` / `start-fw6`;
the keenetic ndm hook of zator uses them to repair only the family whose
rules were lost. The init carries the flag `ZAPRET2_FW_FAMILY_API=1` (and
`functions` keeps a copy for documentation) : the hook reads the line from the
INIT itself without running anything — the init is what receives the command,
and on keenetic zator may replace the init with its overlay while `functions`
stays native — and stays with `start-fw` on builds without it.

**Zator-ready sysv init.** zator used to replace `init.d/sysv/zapret2` with
its own overlay on every install and deploy, and the copy went stale with
every fork release. The fork init now carries the overlay's content itself :

* `Z2R_INIT_API=1` : zator reads the marker and leaves the native init in
  place when the number is not lower than it requires ; no marker (official
  build, old fork) = zator installs its overlay. The number grows only
  together with a fork release that changes the init for zator ;
* keenetic kernel modules (`xt_multiport`, `xt_connbytes`, `xt_NFQUEUE`) at
  `start`, keenetic firmware only (`/bin/ndm` or `ndmc`) ;
* bind-fix for generated packets at PBR (`Z2R_KEENETIC_BINDFIX=auto|1|0`,
  `--bind-fix4/6` prefixed to the nfqws2 args when the build knows them),
  keenetic only : on a VPS with fwmark routing `auto` would enable it by
  itself ;
* `run_daemon` : the daemon gets its own session / process group (`setsid`,
  job control on a live tty, plain `&` as the last resort), stdin from
  `/dev/null`, stderr to `/tmp/<daemon>_N.err` truncated on each start.
  nfqws2 overwrites inherited SIG_IGN with its own handlers, so only group
  separation protects it from Ctrl+C and SIGHUP of an interactive menu.

Covered by `tests/fw_family_smoke.sh` : the apply per family with fake
iptables, the init dispatch, the markers and a bashism guard of the init.

## Tests

`tests/*_smoke.sh` run with fake `iptables` / `ip6tables` / `ipset` in
`PATH` : nothing touches the host, state and call logs live in a temp dir.
Each smoke repeats its scenarios under bash, `sh`, dash (strict POSIX) and
busybox sh when present - the init runs under all of them (procd, sysv,
systemd). Run : `bash tests/<name>_smoke.sh`, success prints `<name> smoke
ok`.

## systemd : the unit no longer kills zapret2 after start

`init.d/systemd/zapret2.service` is byte-identical to upstream. The init
script forks the daemons itself and exits. With upstream's `Type=forking` +
`GuessMainPID=no` and no `PIDFile=`, systemd cannot find a main process once
`ExecStart` returns and immediately runs `ExecStop` : the daemons are killed
and the firewall cleared while the unit reports success. Verified live on
systemd 249 (Ubuntu 22.04) : `Starting ... already running ... Applying
nftables ... Stopping daemon 1 ... Clearing nftables ... Deactivated
successfully ... Started zapret2.service`. If the start takes longer than the
former `TimeoutSec=30sec` at boot - 26 s were seen on a loaded vps before the
daemon was even started - the unit fails by timeout and the daemon dies with
the control group. Either way zapret2 was down after every reboot on a
systemd box and had to be started by hand.

`PIDFile=` is not a fix : the pidfile name depends on the daemon
(`nfqws2_N.pid`, `tpws2_N.pid`) and there may be several. The fork uses
`Type=oneshot` + `RemainAfterExit=yes` : no main pid is needed, `ExecStop`
still runs the init's `stop`, `systemctl status` shows `active (exited)`,
and `TimeoutStartSec=0` because loading lists at boot can be slow. The boot
cycle was verified on the live vps through systemd itself : `systemctl stop`
clears everything, `systemctl start` brings the daemon up inside the service
cgroup with the queue bound and the bypass working. `tests/fw_family_smoke.sh`
guards the three directives.

`nfqws2@.service` (`Type=notify`, one instance per config file, needs
`make systemd`) is a different way to run and is not affected.

## keenetic : "Cannot find xt_multiport.ko" is harmless and usually silent

On Keenetic the init loads three kernel modules before touching the firewall:
`xt_connbytes` (per-connection packet counters for the connbytes match),
`xt_NFQUEUE` (the queue target nfqws2 reads packets from) and `xt_multiport`
(the `-m multiport` iptables match). The first two are required - without
them the rules cannot be created and the init aborts. `xt_multiport` is not:
the standard zapret2 config never uses the multiport match because port sets
are built as ipsets (`zport_tcp` / `zport_udp`), and only the custom.d
examples (`50-discord-media`, `40-webserver`, `50-nfqws-ipset`) reference
`-m multiport`.

The KeeneticOS firmware does not ship `xt_multiport.ko`, so on every
start/restart the init used to print
`Cannot find xt_multiport.ko kernel module, this make some problems. Or not.`
Even then it was informational only - upstream wording ("Or not.") already
said as much. Since the fork's init reads the active custom.d before
complaining, the message is now printed only when a custom script actually
references multiport; standard setups stay silent and keep working exactly
as before.

If you do use a custom.d script with `-m multiport` (or simply want the
module present): install the KeeneticOS component **"Модули ядра для
Netfilter" (Kernel modules for Netfilter)** - it appears in the component
list once OPKG/Entware is enabled, adds `xt_multiport.ko` and other
netfilter modules to `/lib/modules/<kernel>/`, and the next zapret2 start
loads it automatically. Kernel modules must match the KeeneticOS kernel,
which is why they come from the OS component and not from an Entware
package. The same logic is carried by the zator overlay for official
zapret2 builds.

## Build

Releases are built by the `build-fork` workflow (version default:
`v1.0.9-reasm-fix-keeninit`). The default version string identifies binaries
carrying these patches; `keeninit` marks releases whose changes live in the
init/firewall shell layer while the binaries stay on the `reasm-fix` patch
line. `v1.0.9-reasm-fix-snat2` (superseded) rewrote whole
UDP packets too and is broken on keenetic NDM - do not use it.
