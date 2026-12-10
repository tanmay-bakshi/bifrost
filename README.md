# Bifrost

Bifrost shares temporary, consent-gated SSH and network access between peers over WebSockets.
One executable, `bifrost`, runs on Linux, macOS, and Windows. A native iPhone and iPad app provides
foreground network egress.

Capability roles and connection roles are independent:

| Capability role | Responsibility | Connection choices |
| --- | --- | --- |
| Provider | Supplies approved access to its environment | Connect or listen |
| Consumer | Uses a provider through SSH, SOCKS, or a system VPN | Connect or listen |
| Relay | Consumes an approved upstream network and provides it to downstream peers | Connect or listen upstream; listen downstream |
| Broker | Pairs connecting peers by shared join token and forwards WebSockets transparently | Listen |

The side accepting a WebSocket does not determine which environment supplies access. Providers
approve access before capability execution begins. Consumers choose the requested capability.

## Connecting peers

A listening provider with a connecting consumer:

```sh
bifrost provide --listen 0.0.0.0:7071 --join-token 'shared-token'
bifrost access --connect 'ws://provider-host:7071/connect?token=shared-token' \
  --socks-only 127.0.0.1:1080
```

A listening consumer with a connecting provider:

```sh
bifrost access --listen 0.0.0.0:7071 --join-token 'shared-token' \
  --socks-only 127.0.0.1:1080
bifrost provide --connect 'ws://consumer-host:7071/connect?token=shared-token'
```

Both peers connecting through a hosted broker (when neither side can accept inbound connections):

```sh
# Hosted intermediary (optionally behind a TLS reverse proxy):
bifrost broker --listen 0.0.0.0:7071

# Both sides connect using the same join token:
bifrost provide --connect 'wss://broker.example/connect?token=room-secret'
bifrost access --connect 'wss://broker.example/connect?token=room-secret' \
  --socks-only 127.0.0.1:1080
```

The broker pairs any number of concurrent peer connections by matching their `token` query
parameter and forwards WebSocket frames transparently. It does not inspect, limit, or enforce
peer roles, capabilities (SSH, SOCKS, VPN, Relay, or iOS), policies, or reconnection settings.
A waiting peer stays connected until its counterpart joins or the peer disconnects. The broker
exposes generic status at `/` and `/healthz` (`waiting` and `active` counts only, without tokens).

All three arrangements expose the same capability model. Replace `--socks-only` with `--vpn` for
system routing, or omit both to request SSH access. The provider sees the consumer label, requested
capability, and network selectors before granting access.

Choose exactly one of `--connect URL` and `--listen ADDRESS`. A listener generates a random join
token when `--join-token` is omitted. Explicit tokens preserve whitespace and special characters;
the printed join URL percent-encodes them. Listeners expose generic status at `/` and `/healthz`.

Listening providers admit up to 32 independent peer sessions, with serialized terminal consent and
bounded HTTP and negotiation admission. Each consumer invocation attaches one provider to its local
frontend. `--approve-session` explicitly bypasses the provider's live consent prompt; persistent SSH
key installation has a separate `--approve-key-install` decision.

## Sharing an upstream network

A relay forwards TCP, UDP, and resolver requests through one approved upstream provider. It has no
local egress fallback. Upstream approval explicitly includes downstream forwarding, and each
subsequent hop grants its own access. Relays terminate each transport and are trusted with forwarded traffic. Every hop enforces the requested scope; an upstream denial
reaches the final consumer.

```sh
# Environment whose network supplies the destinations.
bifrost provide --listen 0.0.0.0:7071 --join-token 'origin'

# Intermediate environment. Approval at the origin includes forwarding.
bifrost relay --connect 'wss://origin.example/connect?token=origin' \
  --relay-listen 0.0.0.0:7072 --relay-join-token 'relay'

# Another peer uses the origin's network through the intermediary.
bifrost access --connect 'ws://relay-host:7072/connect?token=relay' \
  --socks-only 127.0.0.1:1080
```

Additional relays may connect to that intermediary. Each relay accepts up to 32 downstream sessions
and shares the upstream session's aggregate flow limits. Provider routes carry process-scoped node
IDs, reject cycles, and contain at most 16 nodes. Route selection follows the explicitly connected
upstream; there is no discovery service or routing mesh. Route advertisements describe cooperative
forwarding topology, not cryptographic proof of a destination's identity.

Use `--include-cidr` and `--include-domain` on a relay to restrict the upstream access it
requests. Downstream consumers intersect their requested scope with the advertised upstream grant.
VPN frontends install that effective scope, and disjoint requests fail before routing starts.
Relays provide network access;
an SSH shell capability belongs to the particular host granting it. Ordinary SSH connections can
travel through a relayed SOCKS or VPN network.

## SSH access

```sh
bifrost access --listen 0.0.0.0:7071 --ssh-listen 127.0.0.1:2222
bifrost provide --connect 'wss://support.example/connect?token=<printed-token>'
```

After approval, the consumer prints the username and SSH command for its local proxy. Omit
`--ssh-listen` to select a free loopback port. The proxy preserves remote request acknowledgements,
PTY allocation, window changes, command output, exit status, multiple SSH sessions, and `direct-tcpip`
TCP forwarding (`ssh -L`, `ssh -D`, and `ssh -J` / `-W` `ProxyJump`) over one approved transport.
The provider hosts an embedded SSH service and requires no system SSH daemon.

An ephemeral consumer key is generated by default. To request separate approval to install an
existing key persistently on a POSIX provider:

```sh
bifrost access --listen 0.0.0.0:7071 \
  --consumer-key /path/to/id_ed25519 --persist-consumer-key
```

Windows and iOS do not install persistent SSH keys. The iOS app does not provide SSH shell access.

SSH mode can additionally expose a TCP-only SOCKS listener using SSH `direct-tcpip` channels:

```sh
bifrost access --connect 'wss://provider.example/connect?token=<token>' \
  --ssh-listen 127.0.0.1:2222 --dynamic-forward 127.0.0.1:1080
```

## SOCKS access

`--socks-only ADDRESS` exposes SOCKS5 TCP `CONNECT` and UDP `ASSOCIATE` over the approved network
session, without SSH. Destination names resolve at the final provider, including across relays.

```sh
curl --proxy socks5h://127.0.0.1:1080 https://example.com
```

The SOCKS listener is unauthenticated. Bind it to loopback unless other hosts should deliberately
be able to use the approved network.

## System VPN

The consumer's ordinary applications use a virtual network interface:

```text
consumer applications
    -> platform packet interface
    -> in-process TCP/UDP endpoint
    -> bounded HTTP/2 session inside the approved WebSocket
    -> optional relay hops
    -> provider sockets and native resolver
```

```sh
sudo bifrost access --connect 'wss://provider.example/connect?token=<token>' --vpn
```

With no selectors, `--vpn` routes internet-bound IPv4, IPv6, TCP, UDP, and DNS traffic through the
provider. Include selectors form an allowlist split tunnel, with union semantics:

```sh
sudo bifrost access --listen 0.0.0.0:7071 --vpn \
  --include-cidr 10.20.0.0/16 \
  --include-domain example.com
```

Domain selectors include their apex and all subdomains, use normalized ASCII/IDNA names, and do not
accept wildcard syntax. Unselected traffic remains on the physical network. Domain policies use a
session-scoped synthetic resolver so a selected hostname remains associated with its original
name and address family when the provider opens a destination. CIDR-only policies do not alter DNS.

The consumer creates the TUN interface and owns transactional route/DNS configuration. The
provider opens ordinary outbound sockets and requires no elevation. TCP is terminated locally
with `smoltcp`; its handshake completes only after the provider opens the destination. TCP uses
HTTP/2 `CONNECT`; UDP uses Extended CONNECT and RFC 9297/9298 capsules. A relay forwards those
streams with bounded buffering and releases receive credit only after the next hop admits bytes.

VPN startup verifies dual-stack UDP through the real kernel/TUN path and, where applicable, a
query through the synthetic resolver and provider's native DNS. Failure restores host state.
The transport peer is excluded from tunnel routing. On macOS, directly attached peers use
interface routes; a network change requiring their replacement ends the session and restores the
network so a fresh connection can establish the new path.

This is intentionally a TCP/UDP application tunnel rather than a general IP router. Its important
boundaries are:

- ICMP, multicast, raw IP, and unsolicited inbound listeners are not carried. `ping`, service
  discovery, and protocols built directly on IP do not behave as they do on WireGuard or IPsec.
- The provider creates new outbound sockets, so the destination observes the provider's source address,
  rather than the consumer's. Existing flows cannot resume after WebSocket or HTTP/2 transport loss.
- UDP datagram boundaries and FIFO order are preserved, but HTTP/2 makes delivery ordered rather
  than native-UDP unordered. Bounded queues may discard UDP under sustained pressure; TCP applies
  backpressure instead.
- One session admits at most 256 aggregate TCP and UDP flows. Excess VPN packets that would create
  another flow are discarded until capacity returns; DNS resolver streams have separate reserved
  capacity so long-lived flows cannot starve name resolution.
- The family-independent UDP payload limit is 65,507 bytes, the largest payload representable in a
  minimum-header IPv4 datagram. Larger IPv6 UDP payloads are also rejected so every layer of the
  tunnel enforces the same portable contract.
- IPv4 options and IPv6 extension-header chains other than supported fragmentation are rejected.
  Fragment reassembly accepts at most 64 fragments per datagram, 64 concurrent datagrams, and 4
  MiB of buffered fragment state. A datagram identity that exceeds the fragment limit is kept
  poisoned until its 60-second expiry, so a sustained train of tiny fragments cannot restart the
  same assembly or retain additional payload memory.
- The synthetic resolver is designed around address discovery. It synthesizes A and AAAA directly
  at the original queried name after the provider's native resolver confirms that address family.
  CNAME, HTTPS, and SVCB receive alias-free NODATA, and unsupported record types receive NOTIMP;
  arbitrary DNS records are not proxied.
- Platform `getaddrinfo` errors do not reliably distinguish NXDOMAIN from family-specific NODATA:
  `dns-lookup` can report either as `NoName`. Bifrost conservatively returns NOERROR/NODATA in
  both cases instead of allowing one failed family lookup to suppress a valid lookup for the other
  family. Consequently, synthetic DNS does not preserve authoritative NXDOMAIN semantics.

Routes and split-DNS state are registered transactionally and restored after Ctrl-C (or Ctrl-Break
on Windows), transport loss, setup failure, or normal exit. DNS policy is removed before TUN
routes. Unix also handles SIGTERM and SIGHUP. A private recovery journal lets the next privileged
run remove resources left by a crashed owner, and active sessions periodically reconcile their
routes and DNS after host-network changes. Avoid forcibly terminating the process while it owns the
TUN; the journal cannot compensate for every third-party network manager retaining stale state.
The journal recovery logic has deterministic unit coverage, but an actual privileged SIGKILL and
restart remains a manual integration test rather than a CI test.

Hostname selection necessarily has a few edges:

- Application-controlled DNS-over-HTTPS or DNS-over-TLS bypasses operating-system suffix routing.
  Disable the application's private DNS mode or use CIDR selectors for the resulting destinations;
  routing only the encrypted resolver does not recover the queried hostname.
- Literal IP connections and real addresses already cached by an application carry no hostname to
  match. Restart the application or clear its DNS cache after changing a policy.
- A selected site can depend on identity, API, or CDN names under unrelated domains. Those suffixes
  need their own selectors.
- Synthetic answers are unsigned, and Bifrost does not proxy the DNSSEC records needed to
  authenticate them. Strict consumer-side DNSSEC validation can therefore reject selected names.
- One of `198.18.0.0/16` and `198.19.0.0/16` is reserved for Bifrost's virtual names while domain
  selection is active, so that selected `/16` cannot simultaneously represent real destinations.

## Platform requirements

- Linux VPN consumers need root, `/dev/net/tun`, `CAP_NET_ADMIN`, and `iproute2`. Full-tunnel and
  domain policies additionally require `systemd-resolved` and `resolvectl`.
- macOS VPN consumers need root to configure `utun`, routes, and system DNS. Standalone desktop
  binaries require no Apple Developer membership or provisioning profile.
- Windows VPN consumers need elevation and the signed `wintun.dll` beside `bifrost.exe`. Release
  archives include the pinned DLL and its redistribution license. Bifrost verifies its signature,
  trusted signer, architecture, and file identity before loading it and restricts DLL resolution
  to Windows system directories. Provider-only and SOCKS/SSH modes do not need Wintun.

## Transport security and recovery

HTTP/WS and HTTPS/WSS join URLs are accepted. Plain WS exposes portal traffic and the join token;
use it on trusted networks or within a separately encrypted tunnel. A listener serves HTTP/WS;
terminate public TLS at a reverse proxy and forward its WebSocket to the listener over a trusted
backend connection. Account for both sides of a local reverse proxy when configuring VPN bypasses;
an off-host TLS proxy is the simpler full-tunnel topology.

Dialers honor HTTP proxy environment variables and `NO_PROXY`. WSS peers and HTTPS proxies use
platform certificate verification, including locally installed trust roots and distrust policy.
`--tls-ca-certificate PATH` adds every PEM certificate in a bundle for that invocation and may be
repeated. HTTPS proxies and destination WSS connections are verified independently.

Enable `--reconnect` on both endpoints for bounded recovery. Intervals and outage windows negotiate
to mutually supported values. Retained approval is tied to the same process identities, metadata,
capability, and provider route. A different peer or changed request requires fresh approval.
Rejected handshakes do not extend an existing recovery deadline. Routes and DNS are restored before
another VPN transport is installed. Reconnection restores access for new flows; TCP, UDP, and SSH
sessions from a lost connection are not replayed. Relay transport loss tears down its downstream
sessions; approved peers may reconnect within their negotiated windows after upstream recovery.

All peers use control protocol version 10. After approval, nonempty binary WebSocket messages
carry byte-stream data; an empty binary message ends that direction. Reverse traffic remains
available after write shutdown. The transport driver owns final cleanup, with bounded draining
when an application drops a completed write half. An early WebSocket close is a transport failure.

## Native iOS app

`ios/Bifrost.xcodeproj` builds the iPhone and iPad app for iOS 17 and later. It provides approved
VPN/SOCKS network egress, either by connecting to a consumer or listening for one on its LAN.
The app serves one foreground peer session. It uses the same Rust negotiation, network policies,
TLS verification, reconnection, and TCP/UDP implementation as the CLI.

```sh
rustup target add aarch64-apple-ios aarch64-apple-ios-sim
open ios/Bifrost.xcodeproj
```

Select a signing team and run the `Bifrost` scheme on a device. An Intel simulator additionally
requires `x86_64-apple-ios`. The build phase compiles and links the native Rust static library.
No Network Extension entitlement is required for providing network egress. The app does not
install a system VPN on the phone or offer SSH shell access.

Choose Connect and paste a full join URL, or choose Listen and enter the address and join token.
Allow local-network access when prompted. Private WSS certificate authorities must be installed
and trusted on the device. Plain connections are identified in the approval prompt. Join URLs and
tokens are not saved.

Keep the app foregrounded. Switching apps or locking the device disconnects, cancels retries,
and discards approval and resume credentials. Returning to the app does not automatically reconnect.

```sh
xcodebuild -project ios/Bifrost.xcodeproj -scheme Bifrost \
  -configuration Release -destination 'generic/platform=iOS' CODE_SIGNING_ALLOWED=NO build
xcodebuild test -project ios/Bifrost.xcodeproj -scheme Bifrost \
  -destination 'platform=iOS Simulator,name=iPhone 17'
```

The live UI integration test accepts `TEST_RUNNER_BIFROST_TEST_SERVER_URL`, pointing to a listening
consumer (for WSS, its certificate must be trusted by that simulator). It checks consent and disconnect-on-background.

## Build and validation

Rust 1.91 or later is required.

```sh
cargo build --locked --release --bin bifrost
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --all-targets
```

The executable is `target/release/bifrost` (`bifrost.exe` on Windows). Cargo does not update
previously extracted archives in `dist`. Release packaging builds one executable per target.
Windows packages additionally include Wintun and `WINTUN-LICENSE.txt`.

`tools/build_windows_release.sh` cross-builds and validates the x86-64 MSVC release on macOS,
including static CRT linkage, system-only imports, and pinned Wintun provenance. Linux release
builds use musl and are checked for static linkage. CI exercises native platforms and the iOS app.

Process-level tests cover both connection directions, SSH recovery, bounded admission, multiple
relay hops, and concurrent consumers. Kernel VPN checks require elevation:

```sh
sudo python3 tools/macos_vpn_e2e.py
sudo python3 tools/macos_vpn_e2e.py --skip-build --dialer consumer
python3 tools/docker_e2e.py
python3 tools/docker_vpn_e2e.py --skip-build
```

The macOS tool exercises the production release binary, real `utun`, WSS, DNS, TCP/UDP, recovery,
and cleanup. Docker tests cover isolated Linux networks, SSH, and VPN policy routing. Docker VPN
consumers require `/dev/net/tun`, `CAP_NET_ADMIN`, and the fixture's resolver configuration.

## License

Apache 2.0. See [LICENSE](LICENSE). The separately distributed Wintun binary is governed by
[its bundled license](licenses/WINTUN.txt).
