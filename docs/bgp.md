# BGP rule-set announcer service (`with_bgp`)

The `bgp` service turns `sing-box` into an announce-only BGP-4 speaker that advertises IP prefixes from loaded `route.rule_set` entries and optional static prefixes to one or more BGP peers. It is compiled behind the `with_bgp` Go build tag against upstream `SagerNet/sing-box` `v1.14.11`, keeping the standard `Dockerfile` and `./build-image.sh` build unchanged.

## Build and verify

Standard build (`Dockerfile` and `./build-image.sh`) is unchanged.

Run the stub build check, Linux ARM64 cross-compile check, `corebgp` fork tests, and the full BGP unit and local-peer integration suite under `-race`:

```sh
./bgp/test.sh
```

Set `SING_BOX_SRC=/path/to/SagerNet/sing-box` to reuse a local upstream checkout (read-only via `git archive v1.14.11`) instead of cloning from GitHub, and optionally `SING_BOX_BGP_TEST_SRS=/path/to/geoip.srs` to verify a full round-trip against a real `.srs` file.

Build a reproducible static Linux ARM64 binary (default `GOOS=linux GOARCH=arm64 CGO_ENABLED=0`):

```sh
./bgp/build-binary.sh
```

Build the ARM64 RouterOS container image with `with_bgp` and run the gateway smoke test:

```sh
./build-bgp-image.sh
./tests/gateway.sh sing-box-routeros:bgp-build
```

## Configuration reference

Configure the service under top-level `services` with `"type": "bgp"`. See [bgp/example.json](../bgp/example.json) for a validated configuration (`sing-box check -c /etc/sing-box/example.json`).

### Service options

| Field | Type | Default | Description |
| --- | --- | --- | --- |
| `router_id` | IPv4 string | required | Non-zero unicast IPv4 BGP Identifier. |
| `local_as` | uint32 | unset | Default local ASN (`> 0`) inherited by peers that omit `local_as`. |
| `listen` | IP string | unset | Local IP address for inbound BGP connections. An IPv4 address listens on IPv4 only (`tcp4`); a specific IPv6 address listens on IPv6 only (`tcp6`); `"::"` listens dual-stack (`tcp`). When both `listen` and `listen_port` are unset, no listening socket is opened. |
| `listen_port` | uint16 | `179` when `listen` is set | TCP port for inbound BGP connections. Setting `listen_port` without `listen` binds IPv4-only `0.0.0.0` (`tcp4`). |
| `bind_interface` | string | inherited | Interface name for the listener and default for peer dialers (Linux, macOS, Windows). When unset, outbound dials without `local_address` inherit `route.auto_detect_interface` or `route.default_interface`, and unspecified listeners (`0.0.0.0` or `::`) inherit `route.default_interface`. Setting `bind_interface` overrides those defaults. |
| `routing_mark` | uint32 / hex | inherited | Linux `SO_MARK` for the listener and default for peer dialers. When unset, sockets inherit `route.default_mark` or the `tun.auto_redirect` output mark. Fails service startup and socket setup when `tun.auto_redirect` is enabled and either `routing_mark` or `route.default_mark` is also set. |
| `peers` | array | required | Non-empty list of BGP peer definitions. Each `remote_address` must be unique within a service. |

### Announcement, attribute, safety, and timer options

Every field in this table can be set at the service level as a default and overridden independently on any peer entry:

- Omitting a field on a peer inherits the service default.
- Setting an explicit empty array (`[]`) clears an inherited list field (`rule_set`, `prefixes`, `exclude_rule_set`, `exclude_prefixes`, `next_hop`, `families`, `communities`, `large_communities`). Note that upstream `sing-box format` and multi-file `-c` / `-C` config merging strip empty JSON arrays (`[]`); keep configurations that rely on peer-level `[]` overrides in a single config file and do not rewrite them with `sing-box format`.
- Setting an explicit zero value (`0`, `"0s"`, `false`) overrides a non-zero service default.
- Overriding `prefixes` on a peer does not clear an inherited `rule_set` (and vice versa); pass `"rule_set": []` or `"prefixes": []` to clear the other field.

| Field | Type | Default | Description |
| --- | --- | --- | --- |
| `rule_set` | string or array | unset | `route.rule_set` tags whose destination `ip_cidr` sets are announced. Each peer requires at least one `rule_set` or `prefixes` entry after inheritance. |
| `prefixes` | CIDR or array | unset | Static IPv4 or IPv6 prefixes announced in addition to `rule_set` (for example, a FakeIP range such as `198.18.0.0/15`). |
| `exclude_rule_set` | string or array | unset | `route.rule_set` tags subtracted before announcement. |
| `exclude_prefixes` | CIDR or array | unset | Static prefixes subtracted before announcement (for example, local LAN or peer transit subnets). |
| `next_hop` | IP or array | inferred | At most one IPv4 and one IPv6 next-hop address. For IPv4, falls back to IPv4 `local_address`, then `router_id` (useful when the router overrides next-hop via routing filter). For IPv6, must be a non-link-local unicast address without a zone (link-local `fe80::/10` and zoned addresses are rejected; loopback `::1` is accepted); falls back to IPv6 `local_address` only when `local_address` satisfies that rule, and is otherwise required when `ipv6` is enabled. |
| `families` | string or array | inferred | Enabled unicast families: `"ipv4"`, `"ipv6"`. Defaults to the family of `remote_address` plus any family present in `next_hop`. |
| `origin` | string | `"igp"` | BGP `ORIGIN` attribute: `"igp"`, `"egp"`, or `"incomplete"`. |
| `med` | uint32 | unset | Optional `MULTI_EXIT_DISC` attribute. Omitted on the wire when unset. |
| `local_pref` | uint32 | `100` on iBGP | `LOCAL_PREF` attribute for iBGP (`local_as == remote_as`). Service-level `local_pref` applies to iBGP peers in a mixed iBGP and eBGP service (eBGP peers omit `LOCAL_PREF`) and is rejected if the service has no iBGP peers. Explicit peer-level `local_pref` is rejected on eBGP peers (`local_as != remote_as`). |
| `communities` | string or array | unset | RFC 1997 communities (`ASN:VALUE` or well-known names `no-export`, `no-advertise`, `no-export-subconfed`, `no-peer`, `blackhole`, `graceful-shutdown`). |
| `large_communities` | string or array | unset | RFC 8092 large communities (`GLOBAL:LOCAL1:LOCAL2`). |
| `allow_default_route` | bool | `false` | When `false`, any `0.0.0.0/0` or `::/0` prefix fails startup or rejects a live reload. |
| `max_prefixes` | uint32 | `65536` | Hard cap on total announced prefixes across enabled families. Setting `0` is rejected. |
| `min_ipv4_prefix_length`, `max_ipv4_prefix_length` | uint8 | `0`, `32` | Allowed IPv4 prefix length range. Any prefix outside the range fails startup or rejects a reload. |
| `min_ipv6_prefix_length`, `max_ipv6_prefix_length` | uint8 | `0`, `128` | Allowed IPv6 prefix length range. Any prefix outside the range fails startup or rejects a reload. |
| `hold_time` | duration | `"90s"` | BGP hold time in whole seconds (`"0s"` or `3s`–`65535s`). Keepalive interval is `hold_time / 3` when non-zero; `"0s"` (or negotiating `0` from the peer) disables both HoldTimer and KeepaliveTimer per RFC 4271. |
| `connect_retry_time` | duration | `"5s"` | Outbound TCP dial timeout and connect retry interval. Rejected at peer level when `passive` is `true`. |
| `idle_hold_time` | duration | `"5s"` | Delay before re-dialing after a normal drop or `Cease`. Rejected at peer level when `passive` is `true`. Protocol errors that trigger peer oscillation damping impose `corebgp`'s 60s–300s hold-down instead, during which inbound connections are also refused. |

### Peer options

| Field | Type | Default | Description |
| --- | --- | --- | --- |
| `remote_address` | IP string | required | Unicast IPv4 or IPv6 neighbor address. |
| `remote_port` | uint16 | `179` | Remote BGP TCP port. Rejected when `passive` is `true`. |
| `remote_as` | uint32 | required | Expected peer ASN (`> 0`). |
| `local_as` | uint32 | service `local_as` | Per-peer local ASN override. |
| `local_address` | IP string | unset | Source IP for outbound dials and destination IP check for inbound connections. Must match `remote_address` IP family. Setting `local_address` disables `route.auto_detect_interface` and `route.default_interface` on that peer's outbound socket. |
| `passive` | bool | `false` | When `true`, does not dial out and accepts only inbound connections. Requires `listen` or `listen_port` with a compatible IP family (`0.0.0.0` or IPv4 `listen` accepts IPv4 only; specific IPv6 accepts IPv6 only; `::` accepts both). Peer-level outbound-only options (`remote_port`, `ttl`, `bind_interface`, `routing_mark`, `connect_retry_time`, `idle_hold_time`) are rejected. |
| `md5_password` | string | unset | Requires a Linux kernel with TCP MD5 signature support (`RFC 2385`, up to 80 bytes). Rejected on non-Linux platforms. On the listener, MD5 entries are installed only for peers compatible with the listener's IP family. |
| `ttl` | uint8 | unset | Sets `IP_TTL` or `IPV6_UNICAST_HOPS` on outbound dialed TCP sockets (for example, `1` for direct eBGP or `255` so a remote peer can enable GTSM). Does not enforce inbound RFC 5082 `IP_MINTTL` or `IPV6_MINHOPCOUNT` checks and is rejected on `passive` peers. Supported on Linux, macOS, and BSD; rejected on other platforms such as Windows. |
| `bind_interface` | string | service `bind_interface` | Per-peer outbound interface binding. Overrides service `bind_interface` and `route` network defaults. Rejected when `passive` is `true`. |
| `routing_mark` | uint32 / hex | service `routing_mark` | Per-peer Linux `SO_MARK`. Overrides service `routing_mark` and `route.default_mark`. Rejected at config validation when `passive` is `true`; fails service startup and socket setup when `tun.auto_redirect` is enabled. |

### Protection against unexpected announcements

Safety checks run incrementally during prefix snapshot construction before large allocations. A violation fails service startup on initial load, and on a live reload logs:

```text
rejecting BGP update for <peers> after rule-set <tag> reload (keeping previous routes): <error>
```

and keeps the previously announced routes intact.

- **Default routes**: `0.0.0.0/0` and `::/0` fail with `default route announcement is disallowed: <prefix> (set allow_default_route to true to allow)` unless `allow_default_route` is `true`.
- **Invalid and multicast-overlapping prefixes**: invalid prefixes and non-default prefixes overlapping IPv4 multicast (`224.0.0.0/4`) or IPv6 multicast (`ff00::/8`), including covering supernets such as `192.0.0.0/2` or `f000::/4`, fail with `unexpected invalid or multicast-overlapping prefix: <prefix>`. Restrict other broad unicast prefixes with `min_ipv4_prefix_length` and `min_ipv6_prefix_length`.
- **Prefix length bounds**: prefixes outside the configured range fail with `prefix length out of configured range: <prefix> (allowed /<min>../<max> by min_ipv4_prefix_length and max_ipv4_prefix_length)` (or `min_ipv6_prefix_length` and `max_ipv6_prefix_length` for IPv6).
- **Prefix count cap**: exceeding `max_prefixes` (default `65536`) fails with `prefix count exceeds max_prefixes: limit <N> exceeded`.
- **Inbound updates**: the service is strictly announce-only. Every non-End-of-RIB `UPDATE` received from a peer is discarded without allocating RIB entries or modifying routing state, logging `ignoring inbound UPDATE from peer <addr> (announce-only BGP service)` once per session.
- **Session validation**: `corebgp` rejects unknown peer IPs and mismatched remote ASNs, and `service/bgp` rejects sessions with no mutually supported unicast address family (`Unsupported Capability`).

## Use cases and router integration notes

- **Policy-based gateway routing (MikroTik RouterOS, FRR, BIRD, OpenWrt)**: keep GeoIP or custom prefix lists in `sing-box` (`local` or `remote` rule-sets), let `sing-box` handle periodic updates and caching, and push canonical prefix deltas to the router over eBGP or iBGP without external address-list sync scripts.
- **Router-controlled next-hop**: when the router overrides gateway selection in its own inbound BGP filter (for example, `set gw <container-veth-ip>; accept` on RouterOS), you may omit `next_hop` on IPv4 peers; `sing-box` sends a valid RFC 4271 `NEXT_HOP` using `local_address` or `router_id` so the peer accepts the `UPDATE`.
- **FakeIP advertisement**: combine `rule_set` with `"prefixes": ["198.18.0.0/15"]` so the router forwards both FakeIP traffic and selected direct-IP ranges to the gateway.
- **Shared snapshots across multiple peers**: peers that share the same prefix sources, exclusions, families, and safety limits reference one immutable snapshot in memory.

## Limitations

1. **Non-IP and inverted rule-set entries**: `service/bgp` extracts destination `ip_cidr` sets from referenced rule-sets using the same IP-set extraction that `tun.route_address_set` uses. It ignores non-IP match conditions (such as `domain`, `port`, or `process_name`) and also ignores `invert: true` on rules, so inverted `ip_cidr` rules are extracted as positive prefixes rather than excluded. When a rule-set contains non-IP rule types, `service/bgp` logs `rule-set <tag> contains non-IP rules; only destination ip_cidr entries are used`. A rule-set that contains only `ip_cidr` rules with `invert: true` does not trigger that warning because `sing-box` does not expose rule inversion in rule-set metadata. Use pure, non-inverted IP rule-sets (such as GeoIP `.srs` files) for BGP announcements.
2. **4-octet ASN required**: `corebgp` requires peers to advertise the RFC 6793 4-octet AS capability in `OPEN`. Modern speakers (RouterOS v6/v7, FRR, BIRD, GoBGP, IOS-XR, Junos) enable this by default.
3. **No Route Refresh (RFC 2918) or Graceful Restart helper**: the service does not advertise Route Refresh or Graceful Restart capabilities; reconnecting peers receive a full table sync and End-of-RIB automatically.
4. **Build tags compared to official musl release**: the source build uses `release/DEFAULT_BUILD_TAGS_OTHERS` plus `with_bgp` with `CGO_ENABLED=0` (static Linux ARM64 ELF). It omits `with_naive_outbound`, which requires the Chromium `cronet-go` C toolchain.
5. **Upstream `corebgp` fork dependency**: until the fixes on `vlsi/fixes` (keepalive manager shutdown synchronization `jwhited/corebgp#70`, zero-hold-time timer handling, bounded FSM writes with `WithSendHoldTime`, race-free collision teardown, early-return listener close, and per-server `WithLogger`) are merged and released upstream in `jwhited/corebgp`, this build pins `github.com/jwhited/corebgp` via a Go `replace` directive to `github.com/vlsi/corebgp v0.8.6-0.20261226065213-39b144e9ecd1` (`vlsi/fixes`). Upstreaming `service/bgp` to `SagerNet/sing-box` should target an upstream `corebgp` release containing those fixes (because `go.mod` `replace` directives are not usable in upstream `sing-box` for `go install`).

## Design and upstream integration

The implementation is structured as an upstream-ready service package under `bgp/upstream/`:

- `option/bgp.go`: configuration structs (`BGPServiceOptions`, `BGPAnnouncementOptions`, `BGPPeerOptions`), compatible with `sing-box check`, `sing-box schema`, and `sing-box format` (with the upstream `badjson` caveat that `sing-box format` and multi-file `-c`/`-C` merging strip empty `[]` arrays).
- `include/bgp.go` and `include/bgp_stub.go`: build-tag registration (`with_bgp` / `!with_bgp`), matching upstream optional services such as `with_usbip`.
- `service/bgp/`: BGP speaker service, RFC 4271/4760/4724/6793 UPDATE wire packer, compact prefix snapshot and delta diffing, socket options (`bind_interface`, `routing_mark`, `ttl`, Linux `md5_password`, `NetworkManager` defaults), unit tests, real-peer integration tests, and isolated-process memory measurements.
- `bgp/upstream/patch/sing-box-v1.14.11.patch`: minimal diff against `SagerNet/sing-box` `v1.14.11` (`constant/proxy.go`, `include/registry.go`, `option/service.go`, `go.mod`, `go.sum`) that registers the `bgp` service, preserves explicit empty arrays `[]` during `option.Service` JSON marshaling and unmarshaling for `bgp`, and replaces `github.com/jwhited/corebgp` with `github.com/vlsi/corebgp v0.8.6-0.20261226065213-39b144e9ecd1` (branch `vlsi/fixes`, commit `39b144e9ecd1c9d5efd71a9a287d3083b6f545e8`).

### Why `corebgp`

`github.com/jwhited/corebgp` (`v0.8.5`, MIT license) provides the RFC 4271 BGP-4 finite state machine, RFC 5492 capabilities, RFC 6793 4-octet ASNs, RFC 4271 section 6.8 connection collision resolution, peer oscillation damping, active and passive peering, and Linux TCP MD5 (`RFC 2385`), with zero new transitive dependencies beyond `golang.org/x/sys` (already required by `sing-box`).

Unlike full routing daemons such as GoBGP or bio-routing, `corebgp` stores no Loc-RIB, Adj-RIB-In, or Adj-RIB-Out. `sing-box` already holds each rule-set's merged ranges in `*netipx.IPSet`, so `service/bgp` avoids duplicating a full BGP RIB and keeps per-route memory overhead to a compact pointer-free snapshot (`5` bytes per IPv4 prefix, `17` bytes per IPv6 prefix) shared across peers with the same announcement policy.

### Rule-set lifecycle and reference management

In `sing-box`, `Router.Start` loads remote rule-sets during `StartStateStart`, starts `fswatch` for local rule-sets with `refs > 0` during `StartStatePostStart`, and wipes unreferenced rule-sets (`refs == 0`) via `RuleSet.Cleanup()` during `StartStateStarted`.

`service/bgp` integrates with that lifecycle as follows:

1. `StartStateInitialize`: resolves every tag in `rule_set` and `exclude_rule_set`, calls `RuleSet.IncRef()`, and registers `RuleSet.DecRef()` on the lifecycle scope. This keeps BGP-only rule-sets resident past `Cleanup()` and enables `fswatch` on local files even when no routing rule references them.
2. `StartStateStart`: runs after `Router.Start(StartStateStart)` has loaded local and remote rule-sets. Builds the initial canonical prefix snapshot, validates safety rules, registers `RuleSet.RegisterCallback` (with `UnregisterCallback` on scope close), and starts `corebgp.Server`.
3. Live reload: `LocalRuleSet` and `RemoteRuleSet` invoke callbacks after atomically swapping content. `service/bgp` rebuilds the affected group's snapshot, validates safety limits, and wakes each established peer's single writer goroutine to stream incremental make-before-break delta updates (new prefixes announced before removed prefixes are withdrawn). If a reload violates a safety limit, the service logs an error and keeps the previous valid routes.
4. Shutdown: `scope.Close()` runs cleanups in LIFO order: stops `corebgp.Server` (sending `NOTIFICATION Cease` so peers withdraw routes immediately), unregisters callbacks, and decrements rule-set references.

## Memory overhead measurements

All byte units in this section use binary IEC units (`KiB` = 1,024 bytes, `MiB` = 1,048,576 bytes).

### Platform, dataset, and methodology

- **Host platform**: Apple Silicon `darwin/arm64`, Go `go1.27.1`, `sing-box` `v1.14.11` (`dd41fd809165ededc39f55d8017713cc7a223b30`) with `github.com/vlsi/corebgp v0.8.6-0.20261225235544-f6c087e8c970` (subsequent commits on `vlsi/fixes` through `39b144e9ecd1` and Phase 2 `service/bgp` changes do not alter snapshot or per-route heap structures).
- **Public dataset**: `geoip-ru.srs` from `runetfreedom/russia-v2ray-rules-dat` (SHA-256 `126a864b219e39f2e12c00f60b5b4dc0a7cbf607441d11afaf6ab60ddd572b7e`, 107,096 bytes on disk), which contains **13,315 IPv4 prefixes** (9,985 merged `netipx.IPRange`s) and **12,222 IPv6 prefixes** (9,984 merged `netipx.IPRange`s), for **25,537 prefixes** (19,969 ranges) total.
- **Process isolation**: `TestBGPMemoryMeasurement` runs the test BGP peer in the parent process and spawns a fresh child OS process (`TestBGPMemoryChild`) for each scenario. The child process contains only `sing-box`, excludes the test peer's RIB and sockets, keeps the rule-set resident via a `route.rules` reference in every scenario (so baseline and BGP hold the exact same loaded rule-set), and samples `runtime.MemStats` before GC, after `runtime.GC()` and `debug.FreeOSMemory()`, and OS RSS (`ps -o rss=` and `getrusage.Maxrss`) plus `runtime.NumGoroutine()` before writing any heap profile or counting ranges and prefixes.
- **Matched reload baseline and example policy**: reload scenarios (`*_after_update`) are compared against `geoip_no_bgp_after_update`, which performs the same `.srs` rewrite and waits for `LocalRuleSet` reload without BGP. `geoip_bgp_example_policy` and `geoip_bgp_example_policy_after_update` add `prefixes: ["198.18.0.0/15"]` and `exclude_prefixes: ["192.0.2.0/24"]` to measure the `netipx.IPSetBuilder` path used by [bgp/example.json](../bgp/example.json).
- **Exact allocation attribution**: a separate child pass sets `runtime.MemProfileRate = 1` so `go tool pprof` reports exact live bytes per allocation site without 512 KiB sampling noise (kept separate from the RSS and Heap table below). Per-build temporary allocations are measured directly by `TestBuildPrefixSnapshot_OptionalRealSRSTempAllocations`.

Reproduce locally:

```sh
./bgp/measure-memory.sh /path/to/geoip-ru.srs /tmp/sb-bgp-profiles
go tool pprof -top -inuse_space -base /tmp/sb-bgp-profiles/exact_geoip_no_bgp.heap.pprof \
    /tmp/sb-bgp-profiles/exact_geoip_bgp_active_peer.heap.pprof
```

### Measured results

Steady-state GeoIP scenarios are diffed against `geoip_no_bgp`; reload scenarios (`*_after_update`) are diffed against `geoip_no_bgp_after_update`.

| Scenario | Ranges | Announced routes | Pre-GC HeapAlloc | Post-GC HeapAlloc | Heap delta vs baseline | HeapInuse | Current RSS | RSS delta vs baseline | TotalAlloc delta | Goroutines |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `baseline_1prefix_no_bgp` | 1 | 0 | 1.14 MiB | 1.10 MiB | — | 2.30 MiB | 26.66 MiB | — | — | 6 |
| `baseline_1prefix_bgp_active_peer` | 1 | 1 IPv4 | 1.19 MiB | 1.13 MiB | **+22.6 KiB** | 2.39 MiB | 27.84 MiB | +1.19 MiB | +0.03 MiB | 12 |
| `synth_1000_no_bgp` | 1,000 | 0 | 1.17 MiB | 1.16 MiB | — | 2.25 MiB | 26.59 MiB | — | — | 6 |
| `synth_1000_bgp_active_peer` | 1,000 | 1,000 IPv4 | 1.25 MiB | 1.18 MiB | **+23.6 KiB** | 2.52 MiB | 28.02 MiB | +1.42 MiB | +0.10 MiB | 12 |
| `synth_10000_no_bgp` | 10,000 | 0 | 1.67 MiB | 1.65 MiB | — | 2.64 MiB | 28.52 MiB | — | — | 6 |
| `synth_10000_bgp_active_peer` | 10,000 | 10,000 IPv4 | 1.79 MiB | 1.72 MiB | **+79.5 KiB** | 2.80 MiB | 30.23 MiB | +1.72 MiB | +0.81 MiB | 12 |
| `geoip_no_bgp` (`ru.srs`) | 19,969 | 0 | 2.23 MiB | 2.22 MiB | — | 3.26 MiB | 30.53 MiB | — | — | 6 |
| `geoip_bgp_no_peer` (`ru.srs`, passive) | 19,969 | 0 (13,315 ready) | 2.30 MiB | 2.30 MiB | **+79.6 KiB** | 3.34 MiB | 31.77 MiB | +1.23 MiB | +1.31 MiB | 9 |
| `geoip_bgp_active_peer` (`ru.srs`, IPv4) | 19,969 | 13,315 IPv4 | 2.39 MiB | 2.32 MiB | **+96.0 KiB** | 3.41 MiB | 31.41 MiB | +0.88 MiB | +1.38 MiB | 12 |
| `geoip_bgp_dualstack_active_peer` (`ru.srs`, v4+v6) | 19,969 | 13,315 v4 + 12,222 v6 | 2.68 MiB | 2.52 MiB | **+304.2 KiB** | 3.55 MiB | 32.88 MiB | +2.34 MiB | +2.53 MiB | 12 |
| `geoip_bgp_example_policy` (`ru.srs`, +FakeIP/-TEST-NET) | 19,969 | 13,316 IPv4 | 2.37 MiB | 2.31 MiB | **+91.1 KiB** | 3.31 MiB | 36.98 MiB | +6.45 MiB | +9.06 MiB | 12 |
| `geoip_no_bgp_after_update` (`ru.srs`, +100/-100 IPv4) | 19,996 | 0 | 6.29 MiB | 2.23 MiB | — | 3.25 MiB | 33.84 MiB | — | — | 6 |
| `geoip_bgp_after_update` (`ru.srs`, +100/-100 IPv4) | 19,996 | 13,315 IPv4 | 5.69 MiB | 2.32 MiB | **+89.1 KiB** | 3.46 MiB | 35.52 MiB | +1.67 MiB | +2.67 MiB | 12 |
| `geoip_bgp_example_policy_after_update` (`ru.srs`, +FakeIP/-TEST-NET) | 19,996 | 13,216 IPv4 | 5.44 MiB | 2.32 MiB | **+95.0 KiB** | 3.43 MiB | 37.70 MiB | +3.86 MiB | +18.02 MiB | 12 |

Note: in `geoip_bgp_example_policy_after_update`, the 100 added `/24` prefixes inside `198.18.0.0/24`–`198.18.198.0/24` (even third octets) coalesce into the static `198.18.0.0/15` prefix while 100 original prefixes are removed (`13,316 - 100 = 13,216` announced IPv4 prefixes).

### Fixed cost vs per-route cost and dominating structures

Exact `MemProfileRate = 1` heap profiles (`exact_geoip_no_bgp.heap.pprof` vs `exact_geoip_bgp_active_peer.heap.pprof`, where `pprof` prints binary 1,024-byte `kB` = `KiB`) show:

1. **Dominant structure in `sing-box` itself (unchanged by BGP)**: `github.com/sagernet/sing-box/common/srs.readIPSet` holds **1,144.13 KiB** (`1.12 MiB`, `86.6%` of profiled live heap without BGP) for the 19,969 `netipx.IPRange` entries (`48` bytes each plus slice overhead).
2. **Does the BGP library duplicate prefixes?** **No.** `github.com/jwhited/corebgp` (replaced by `vlsi/corebgp`) holds **about 8.4 KiB total** across `Server`, `peer`, `fsm`, and session timers (`corebgp.(*peer).run` 1.09 KiB flat / 1.31 KiB cum, `corebgp.newPeer` 1.05 KiB flat / 1.29 KiB cum, `corebgp.newFSM` 0.53 KiB flat / 0.77 KiB cum, `corebgp.(*Server).Serve` 0.45 KiB flat / 1.23 KiB cum, `corebgp.(*fsm).established` 0.33 KiB flat / 0.98 KiB cum, plus timers and reader state), with **0 bytes per prefix**.
3. **Fixed BGP overhead (independent of route count)**:
   - Go heap: **about 22.6 KiB** (`+137` objects) per active peer, including a single reusable `4.22 KiB` UPDATE wire packing buffer in `peerController.runSession` and about `8.4 KiB` for `corebgp`.
   - Goroutines and stacks: **+6 goroutines** (`+32–64 KiB` stack) for an active peer (`+3` when no peer is connected).
   - RSS: **about 0.9–1.4 MiB** for the fast path (OS page granularity, goroutine stacks, and TCP/runtime overhead).
4. **Route-dependent retained BGP overhead**:
   - `service/bgp.buildPrefixSnapshot` holds **72.05 KiB** for 13,315 IPv4 prefixes (`13,315 × 5` bytes = `66,575` bytes in a single pointer-free `[]ipv4Prefix` slice rounded to a 72 KiB Go span; **about 5.5 B/prefix**).
   - Dual-stack adds `12,222 × 17` bytes (about `202.9 KiB` exact payload, `+208.2 KiB` post-GC heap delta above IPv4-only) in a pointer-free `[]ipv6Prefix` slice (**about 17.4 B/IPv6 prefix**).
   - Both slices contain no pointers, so Go's GC marks them `noscan` and skips scanning them. Multiple peers sharing the same prefix source share one snapshot pointer.
5. **Temporary build and reload allocations**:
   - Retained steady-state heap after a live reload matches pre-update steady state (`+89.1 KiB` on the fast path and `+95.0 KiB` on the example policy path vs `geoip_no_bgp_after_update`).
   - Transient per-build allocations measured directly by `TestBuildPrefixSnapshot_OptionalRealSRSTempAllocations` on `ru.srs` depend on whether the fast path or `netipx.IPSetBuilder` path runs:
     - **Fast path** (single IP-only `rule_set`, no static `prefixes` or exclusions): **1.30 MiB** (`1358390` bytes) temporary `TotalAlloc` per IPv4 build (**2.35 MiB** / `2466878` bytes dual-stack), coming from `netipx.IPRange.AppendPrefixes` expanding ranges into `netip.Prefix` chunks before packing into the `65.0 KiB` (`267.9 KiB` dual-stack) retained slice. Across startup and one reload (`geoip_bgp_after_update`), process `TotalAlloc` increases by **+2.67 MiB** over `geoip_no_bgp_after_update`.
     - **Combined-policy path** (`example.json`: `rule_set` + `prefixes: ["198.18.0.0/15"]` + `exclude_prefixes: ["192.0.2.0/24"]`, built via `netipx.IPSetBuilder`): **8.98 MiB** (`9411790` bytes) temporary `TotalAlloc` per IPv4 build (**10.03 MiB** / `10519160` bytes dual-stack), which is reclaimed on GC (post-GC heap delta stays **+91.1 KiB** steady-state and **+95.0 KiB** after reload) while leaving higher transient RSS (`+6.45 MiB` startup, `+3.86 MiB` after reload vs matched reload baseline) on macOS.
   - Delta transmission itself walks the old and new sorted slices with a zero-allocation two-pointer scan into the peer's reusable `4 KiB` UPDATE buffer.
6. **Binary size overhead (`GOOS=linux GOARCH=arm64 CGO_ENABLED=0`)**:
   - Without `with_bgp`: `66191484` bytes (`63.13 MiB`, SHA-256 `917c518879cced65390b4106d39b84097d7678f9e29effa1e6ed14c694d7177b`)
   - With `with_bgp`: `66388092` bytes (`63.31 MiB`, **+196608 bytes / +192 KiB / +0.30%**)
   - Two consecutive builds of `./bgp/build-binary.sh` produced identical SHA-256 `4c042a428a80dd2e84114b4c658be8880580f7319187aec76c46ecb9b368c501`.

### Measurement limitations and container verification

- Memory measurements were collected on `darwin/arm64` inside a Go test binary (`bgp.test`), so absolute baseline RSS (about 27–34 MiB) reflects the macOS test binary and macOS `MADV_FREE` page retention (which keeps freed Go pages counted in RSS after a reload or `IPSetBuilder` allocation spike until OS memory pressure). On Linux ARM64 (RB5009 / Alpine musl) with `sing-box` alone and `MADV_DONTNEED`, absolute baseline RSS and post-spike RSS retention will differ, while Go heap deltas (about `23 KiB` fixed plus `5.5 B/IPv4` and `17.4 B/IPv6`) and per-build temporary `TotalAlloc` are architecture-independent on 64-bit platforms.
- The `linux/arm64` container image built by `./build-bgp-image.sh` (`sing-box-routeros:bgp-build`, 89.7 MB) passed `./tests/gateway.sh sing-box-routeros:bgp-build`, `sing-box check -c /etc/sing-box/example.json`, and `sing-box schema` under local Docker (OrbStack).
