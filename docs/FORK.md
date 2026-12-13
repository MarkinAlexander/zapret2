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
fake-snat. Both must not run together - nfqws2 and the kernel MASQUERADE rule
would process the same generated packets twice. When upgrading a keenetic
installation that already has a copy of the script in
`init.d/sysv/custom.d/` or `init.d/openwrt/custom.d/`, remove or rename it
(`*.off`) and restart zapret2. Fork builds without fake-snat still need the
script.

## Build

Releases are built by the `build-fork` workflow (version default:
`v1.0.9-reasm-fix-snat2`). The default version string identifies binaries
carrying these patches.
