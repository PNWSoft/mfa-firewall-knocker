# CrowdSec example

An example [CrowdSec](https://www.crowdsec.net/) setup that bans sources repeatedly failing to
sign in to MFAWeb. It is an example, not a supported part of the project: it was tested against
CrowdSec 1.8.3 on Ubuntu 24.04 with sample log lines, not against a production deployment, and
CrowdSec's own behavior may change between versions. Read it before you use it.

MFAWeb already rate-limits per source and has no account lockout by design (see SECURITY.md).
This adds something the application deliberately doesn't do itself: a ban at the firewall for a
source that keeps failing, applied by a CrowdSec bouncer you install separately.

## What it reads

MFAWeb's `[PROBE]` lines: events anyone on the internet can trigger before signing in, such as a
sign-in attempt for an address with no passkey or no account, an unknown credential, a failed
passkey assertion, an invalid or expired provisioning or registration link, a wrong enrolment
password, and in a TOTP build a failed TOTP sign-in. Each ends with the address MFAWeb saw:

```
[2026-12-18 18:41:57 UTC] [WRN] [PROBE] Passkey sign-in attempted for 'a@example.com' (no such account) from 192.0.2.10
```

The parser takes the address from the end of the line only, because the message can contain
request-derived text. MFAWeb ignores `X-Forwarded-For`, so that address is the TCP peer.

It does not see:

- attempts for addresses outside `AllowedDomains` (MFAWeb only counts those);
- requests the rate limiter refused (429 responses aren't logged);
- anything past MFAWeb's probe-log cap of **5 lines per source per hour, and 50 overall**. The
  rest are counted in an hourly summary line, which the parser skips.

## Thresholds

The scenarios trigger on the **5th `[PROBE]` line from one source** within about an hour (a leaky
bucket of capacity 4 that drains one event an hour; in testing, five lines 14 minutes apart
triggered). Five matches the cap above: a
source gets at most five lines in each of MFAWeb's one-hour windows, so a higher threshold would
rarely trigger. A legitimate user who mistypes their address or password five times will be
banned too.

So can anyone who shares the user's source. Five attempts with made-up addresses are enough, and
everyone behind that IPv4 address (an office or hotel NAT, a carrier's shared address) or in that
IPv6 `/56` is banned with them, for every port the bouncer covers. A `/56` can also hold more than
one customer, and carrier proxies put many users behind one address. If that matters for your
users, scope the bouncer to MFAWeb's port where it supports that, or raise the threshold.

A "source" follows MFAWeb's own definition:

- **IPv4:** the address (`mfa-firewall-knocker/probe-ipv4`).
- **IPv6:** the `/56` the address belongs to (`mfa-firewall-knocker/probe-ipv6`), and the ban is
  a **range** decision for that `/56`. An IPv6 customer usually holds a `/56` or `/64`, so per-
  address counting would let one attacker change addresses on every attempt. In testing, five
  lines from five different addresses in one `/56` produced one range ban.

## Files

| File | Goes in |
|---|---|
| `parsers/s01-parse/mfa-firewall-knocker-probe.yaml` | `/etc/crowdsec/parsers/s01-parse/` |
| `scenarios/mfa-firewall-knocker-probe-ipv4.yaml` | `/etc/crowdsec/scenarios/` |
| `scenarios/mfa-firewall-knocker-probe-ipv6.yaml` | `/etc/crowdsec/scenarios/` |
| `acquis.d/mfa-firewall-knocker.yaml` | `/etc/crowdsec/acquis.d/` |
| `profiles/mfa-firewall-knocker-profile.yaml` | optional, see below |

The acquisition file reads `/var/log/mfa-auth/mfaweb_*.log`, the Linux default. On Windows the
default is `C:\ProgramData\MFAAuth\Logs\mfaweb_*.log`; adjust it if you set `LogPath`. Keep the
label `type: mfa-web`, which the parser matches on. Then restart CrowdSec.

### Ban length (optional profile)

CrowdSec's default profiles ban for 4 hours. The optional profile bans for 15 minutes the first
time and 15 minutes longer each time the same address or range is banned again, up to 2 hours.
Profiles are evaluated in order, so paste it above the default ones in
`/etc/crowdsec/profiles.yaml`, followed by a `---` line. In testing, three bans in a row for the
same source lasted 15, 30 and 45 minutes.

## Before relying on it

- **Install a bouncer.** CrowdSec on its own only makes decisions; a bouncer enforces them.
- **Check that your bouncer enforces IPv6 range decisions.** The IPv6 scenario's bans are `/56`
  ranges. With `crowdsec-firewall-bouncer` 0.0.38 (December 2026), the mode mattered:
  - `mode: iptables` (ipset, the iptables package's default) stored the `/56` as a range, and a
    test host inside it was blocked while one outside it was not.
  - `mode: nftables` stored it as a single address (`2001:db8:1:ab00::`), so a host elsewhere in
    the `/56` was **not** blocked. IPv4 bans worked in both modes. This matches an open report on
    the bouncer's issue tracker; later versions may differ.
  - A pull request to the bouncer, not merged at the time, adds an experimental
    `nftables.enable_experimental_ranges` option. A build of it (0.0.38 plus that change) stored
    the `/56` as a range in nftables mode and blocked the test host, including when an overlapping
    single-address ban was added and the range ban was then removed.

  Whatever you run, test it: add a range decision by hand (`cscli decisions add --range
  2001:db8::/56 --duration 5m`), check what the bouncer writes into the firewall, and if you can,
  try a connection from an address inside the range other than its first.
- **Allowlist your own admin networks** if a ban there would lock you out of more than this
  service: a firewall bouncer usually blocks the source entirely, not only MFAWeb's port.
- **Test with your own logs:** `cscli explain --file <log> --type mfa-web` shows each line's parse
  result and which scenario it reached.
