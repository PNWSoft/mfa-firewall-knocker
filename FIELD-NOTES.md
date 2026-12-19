# Field notes

These are observations from my own testing: one carrier, the few phones and laptops I had to hand,
over a few days. They aren't part of the project's documentation or its security
claims, and they may not hold on another network, or on the same one next month.

## AT&T hotspots, IPv6 and port 8443

This is one instance of the limitation the README already describes: a grant follows the address
the sign-in arrived from, so anything that makes the sign-in and the tunnel leave from different
addresses breaks it. This note covers IPv6 only.

**What I saw.** A user reported that signing in through a phone's AT&T hotspot worked, a grant was
opened, but WireGuard on the laptop never connected. I reproduced it. The sign-in arrived from
addresses like `2600:387:<x>:<y>::9` and `::3` (very short interface IDs, which changed between
attempts), while WireGuard's UDP came from the laptop's own address in an unrelated `/64`.
`Ipv6GrantPrefixLength` can't bridge that.

This happened with both an Android and an iPhone hotspot, both on the same business plan, which
may not behave like consumer plans. It happened only for devices *on* the hotspot: signing in and
running WireGuard on the phone itself worked. I had only tested from phones directly, not from
devices tethered to them, so I hadn't seen it before. The addresses were AT&T's, not those of
iCloud Private Relay or a VPN on the laptop (the look-alike case the README describes).

**What I think is going on.** My guess is an intercepting proxy or similar middlebox on AT&T's side
for tethered traffic: something terminates the device's TCP connection to 8443 and opens its own
to my server, while the UDP arrived from the laptop's own address. This is an inference from the
addresses; I haven't confirmed it with AT&T. It doesn't extend to the sign-in itself. TLS runs end
to end between the browser and MFAWeb, and the browser accepted the certificate without a warning.
Since no other valid certificate exists for my host name, that session could only have ended at my
server: the relay carried encrypted bytes it can't read or change. Doing more would mean breaking
TLS. Nor could the relay send the browser to a look-alike site instead: a passkey only works on the
domain it was registered for, and the browser won't offer it anywhere else. What the relay does
change is the source address, which is the whole problem described here.

MFAWeb grants the address it sees, which here was the carrier's. That is the shared-address
limitation the README already describes: the grant covers an address that isn't the user's alone
(with `Ipv6GrantPrefixLength` at 64, that address's `/64`) until it expires. It doesn't let the user
in, and the WireGuard keys are still required.

**What worked for me, for now.** Moving MFAWeb from 8443 to an unusual port (I used TCP 51280). A
throwaway HTTPS listener on that port, which only logged the peer address, saw the laptop's own
IPv6 address. After the move, sign-ins through both the Android and the iPhone hotspot came from
the same address WireGuard used, and the tunnel connected. This worked when I tested it and is not
necessarily a fix: AT&T doesn't publish what it intercepts, so there's no way to show it will keep
working, and if they start intercepting that port too, the problem comes back. I tried only 8443
and 51280; I don't know which ports AT&T intercepts or how they decide,
or whether other carriers do something similar. If it stops working for you, check the addresses
again (below) before assuming something else broke.

The port number is not a security measure, and I'm not suggesting it as one: MFAWeb is exactly as
exposed on 51280 as on 8443. 8443 remains the documented default.

Things to know if you try the same:

- MFAWeb has one HTTPS listener, and every `AdditionalOrigins` entry must use `AppUrl`'s port, so I
  couldn't keep 8443 alive alongside the new port. Moving the port moved the whole site: the
  Kestrel URL, `AppUrl`, every `AdditionalOrigins` entry, MFAAdmin's `BouncerUrl` (the emailed
  links), the host firewall rule, and anything that monitors the URL.
- Existing passkeys kept working once `AppUrl` was updated: a passkey's RP ID is the host name,
  without a port.
- Old bookmarks and links already emailed stop working.
- I used 51280, which is easy to mistype as WireGuard's 51820; choose something less similar.
  Ports this high can fall inside the OS's range for outgoing connections, and networks that allow
  only common ports will block them.

**How to tell whether you're seeing this.** Compare the address in the grant (the access-granted
page, MFAWeb's or MFAService's log, or the firewall rule) with the source of the packets arriving
on the WireGuard port: `tcpdump -ni <if> udp dst port <port>`. `wg show` won't help here, since
handshakes the firewall drops never reach WireGuard. If the handshakes come from an address no
grant covers, and the sign-in address looks like infrastructure (for example a very short
interface ID such as `::3`, where a device's is normally 64 random-looking bits), this may be what
you're seeing.

**Not tried.** HTTP/3, which runs over UDP and so might take the same path as WireGuard instead of
the intercepted TCP one. MFAWeb doesn't enable it today, and a browser makes its first request over
TCP before it learns a site offers HTTP/3, so whether the request that opens the grant would
actually use it is an open question. I also don't know of a response header that would change any
of this: if the connection is intercepted below TLS, nothing the page sends is visible to whatever
intercepts it.
