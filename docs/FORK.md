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

* **fake-snat — keenetic NDM NAT fix**
  keenetic NDM does not NAT locally generated packets properly : IP fragments
  never get NAT (conntrack creates no entries for them), so ipfrag strategies
  silently died at BCP38-filtering ISPs. nfqws2 rewrites the source IPv4 of
  raw-sent packets (whole UDP, fragmented UDP, fragmented TCP) to the IPv4
  address of the outgoing interface. Whole TCP packets are never rewritten.
  Incremental (RFC 1624) checksum updates preserve badsum and ipfrag
  semantics. Enabled automatically on keenetic NDM kernels,
  `--fake-snat[=0|1|auto]` overrides.
* **hardware fastpath TLS reasm fix** — `nfq2: fix TLS reasm desync on
  hardware fastpath routers`, `nfq2: autodetect hw fastpath for TLS reasm`
* **nfqws2: do not load hostlists/ipsets contents in --dry-run**

## keenetic : remove `10-keenetic-udp-fix`

The custom script `init.d/custom.d.examples.linux/10-keenetic-udp-fix`
(masquerade by desync mark) is not shipped anymore : its job is done by
fake-snat. The two must not be processed together - nfqws2 and the kernel
MASQUERADE rule handle the same generated packets.

`common/keenetic-udp-fix-remove.sh` cleans up what is left of the script on an
existing installation : the file in the active `init.d/sysv/custom.d` or
`init.d/openwrt/custom.d` and its `-o <wan> -p udp -m mark --mark
$DESYNC_MARK/$DESYNC_MARK -j MASQUERADE` rules in nat POSTROUTING. The rules
need an explicit cleanup : the init script deletes the rules of a custom
script only through the script itself, and the file is usually already gone
together with the old tree.

zapret2 runs the script itself :

* `common/linux_fw.sh` - after every firewall apply with iptables, so a file
  put back into `custom.d` by an installer (zator's `z2r.sh` downloads it from
  upstream until its own code is updated) stops acting at once;
* `install_easy.sh` - during installation, before the service is started.

The script does nothing unless all of these hold : keenetic ndm firmware, the
installed nfqws2 knows `--fake-snat`, the option is not disabled in config
(`--fake-snat=0` means the udp fix is needed again), and the file or its rule
is still there. On other systems it exits silently. It is safe to run by hand :
`sh common/keenetic-udp-fix-remove.sh`.

A file in `custom.d` cannot be disabled by renaming : the init script sources
every file of the directory regardless of its suffix. Fork builds without
fake-snat still need the udp fix and keep the example.

## Build

Releases are built by the `build-fork` workflow (version default:
`v1.0.9-reasm-fix-snat2`). The default version string identifies binaries
carrying these patches.
