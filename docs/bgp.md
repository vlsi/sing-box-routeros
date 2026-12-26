# BGP rule-set announcer service (`with_bgp`)

The `bgp` service turns `sing-box` into an announce-only BGP-4 speaker that advertises IP prefixes from loaded `route.rule_set` entries and optional static prefixes to one or more BGP peers. It is built as an opt-in feature behind the `with_bgp` Go build tag against upstream `SagerNet/sing-box` `v1.14.11` so the standard `Dockerfile` and `build-image.sh` build stay unchanged.

## Design and upstream integration

The implementation is structured as an upstream-ready service package under `bgp/upstream/`:

- `option/bgp.go`: configuration structs (`BGPServiceOptions`, `BGPAnnouncementOptions`, `BGPPeerOptions`), compatible with `sing-box check`, `sing-box format`, and `sing-box schema`.
- `include/bgp.go` and `include/bgp_stub.go`: build-tag registration (`with_bgp` / `!with_bgp`), matching upstream optional services such as `with_usbip`.
- `service/bgp/`: BGP speaker service, RFC 4271/4760/4724/6793 UPDATE wire packer, compact prefix snapshot and delta diffing, socket options (`bind_interface`, `routing_mark`, `ttl`, Linux `md5_password`), unit tests, real-peer integration tests, and isolated-process memory measurements.
- `bgp/upstream/patch/sing-box-v1.14.11.patch`: minimal diff against `SagerNet/sing-box` `v1.14.11` (`constant/proxy.go`, `include/registry.go`, `go.mod`, `go.sum`) that registers the `bgp` service and replaces `github.com/jwhited/corebgp` with `github.com/vlsi/corebgp v0.8.6-0.20261225223830-4dca694abaac` (branch `vlsi/fixes`, commit `4dca694abaac55ce6f83f6acc06c70c3a853e90a`), which adds keepalive manager shutdown synchronization on reconnect (`jwhited/corebgp#70`) and RFC 4271 section 8.2.2 zero-hold-time timer handling.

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

## Configuration reference

Configure the service under top-level `services` with `"type": "bgp"`. See [bgp/example.json](../bgp/example.json) for a validated example.

### Service options

| Field | Type | Default | Description |
| --- | --- | --- | --- |
| `router_id` | IPv4 string | required | Non-zero unicast IPv4 BGP Identifier. |
| `local_as` | uint32 | unset | Default local ASN (`> 0`) inherited by peers that omit `local_as`. |
| `listen` | IP string | unset | Local address to accept inbound BGP connections. When both `listen` and `listen_port` are unset, no listening socket is opened. |
| `listen_port` | uint16 | `179` when `listen` is set | TCP port for inbound BGP connections. Setting `listen_port` alone binds `0.0.0.0`. |
| `bind_interface` | string | unset | Interface name for the listener and default for peer dialers (Linux, macOS, Windows). |
| `routing_mark` | uint32 / hex | unset | Linux `SO_MARK` for the listener and default for peer dialers. |
| `peers` | array | required | Non-empty list of BGP peer definitions. Each `remote_address` must be unique within a service. |

### Announcement, attribute, safety, and timer options

All fields below can be set at the service level as defaults and overridden on any peer entry.

| Field | Type | Default | Description |
| --- | --- | --- | --- |
| `rule_set` | string or array | unset | `route.rule_set` tags whose destination `ip_cidr` sets are announced. At least one `rule_set` or `prefixes` entry is required per peer. |
| `prefixes` | CIDR or array | unset | Static IPv4 or IPv6 prefixes announced in addition to `rule_set` (for example, a FakeIP range such as `198.18.0.0/15`). |
| `exclude_rule_set` | string or array | unset | `route.rule_set` tags subtracted before announcement. |
| `exclude_prefixes` | CIDR or array | unset | Static prefixes subtracted before announcement (for example, local LAN or peer transit subnets). |
| `next_hop` | IP or array | inferred | At most one IPv4 and one IPv6 next-hop address. For IPv4, falls back to IPv4 `local_address`, then `router_id` (useful when the router overrides next-hop via routing filter). For IPv6, falls back to IPv6 `local_address`; otherwise required when `ipv6` is enabled. |
| `families` | string or array | inferred | Enabled unicast families: `"ipv4"`, `"ipv6"`. Defaults to the family of `remote_address` plus any family present in `next_hop`. |
| `origin` | string | `"igp"` | BGP `ORIGIN` attribute: `"igp"`, `"egp"`, or `"incomplete"`. |
| `med` | uint32 | unset | Optional `MULTI_EXIT_DISC` attribute. Omitted on the wire when unset. |
| `local_pref` | uint32 | `100` on iBGP | `LOCAL_PREF` attribute. Sent on iBGP (`local_as == remote_as`) and rejected in config validation on eBGP (`local_as != remote_as`). |
| `communities` | string or array | unset | RFC 1997 communities (`ASN:VALUE` or well-known names `no-export`, `no-advertise`, `no-export-subconfed`, `no-peer`, `blackhole`, `graceful-shutdown`). |
| `large_communities` | string or array | unset | RFC 8092 large communities (`GLOBAL:LOCAL1:LOCAL2`). |
| `allow_default_route` | bool | `false` | When `false`, any `0.0.0.0/0` or `::/0` prefix fails startup or rejects a live reload. |
| `max_prefixes` | uint32 | `65536` | Hard cap on total announced prefixes across enabled families. Setting `0` is rejected. |
| `min_ipv4_prefix_length`, `max_ipv4_prefix_length` | uint8 | `0`, `32` | Allowed IPv4 prefix length range. Any prefix outside the range fails startup or rejects a reload. |
| `min_ipv6_prefix_length`, `max_ipv6_prefix_length` | uint8 | `0`, `128` | Allowed IPv6 prefix length range. Any prefix outside the range fails startup or rejects a reload. |
| `hold_time` | duration | `"90s"` | BGP hold time in whole seconds (`"0s"` or `3s`–`65535s`). Keepalive interval is `hold_time / 3` when non-zero; `"0s"` (or negotiating `0` from the peer) disables both HoldTimer and KeepaliveTimer per RFC 4271. |
| `connect_retry_time` | duration | `"5s"` | Outbound TCP dial timeout / connect retry interval. |
| `idle_hold_time` | duration | `"5s"` | Delay before re-dialing after a normal drop or `Cease`. Protocol errors that trigger peer oscillation damping impose `corebgp`'s 60s–300s hold-down instead, during which inbound connections are also refused. |

### Peer options

| Field | Type | Default | Description |
| --- | --- | --- | --- |
| `remote_address` | IP string | required | Unicast IPv4 or IPv6 neighbor address. |
| `remote_port` | uint16 | `179` | Remote BGP TCP port. |
| `remote_as` | uint32 | required | Expected peer ASN (`> 0`). |
| `local_as` | uint32 | service `local_as` | Per-peer local ASN override. |
| `local_address` | IP string | unset | Source IP for outbound dials and destination IP check for inbound connections. Must match `remote_address` IP family. |
| `passive` | bool | `false` | When `true`, does not dial out and accepts only inbound connections. Requires `listen` or `listen_port`; peer-level outbound-only options (`remote_port`, `ttl`, `bind_interface`, `routing_mark`, `connect_retry_time`) are rejected. |
| `md5_password` | string | unset | Linux TCP MD5 signature (`RFC 2385`, up to 80 bytes). Rejected on non-Linux platforms. |
| `ttl` | uint8 | unset | Sets `IP_TTL` / `IPV6_UNICAST_HOPS` on outbound dialed TCP sockets (for example, `1` for direct eBGP or `255` so a remote peer can enable GTSM). Does not enforce inbound RFC 5082 `IP_MINTTL` / `IPV6_MINHOPCOUNT` checks or apply to passive/inbound sockets. Supported on Linux, macOS, and BSD; rejected on other platforms such as Windows. |
| `bind_interface` | string | service `bind_interface` | Per-peer outbound interface binding. |
| `routing_mark` | uint32 / hex | service `routing_mark` | Per-peer Linux `SO_MARK`. |

### Protection against unexpected announcements

- **Outbound**: default routes (`0.0.0.0/0`, `::/0`) are refused unless `allow_default_route` is `true`; multicast prefixes are refused; `min_*` / `max_*` prefix length bounds and `max_prefixes` (default `65536`) are enforced incrementally before large allocations. A violation fails startup on initial load and rejects the reload (keeping existing announced routes) on live updates.
- **Inbound**: the service is strictly announce-only. Every non-End-of-RIB `UPDATE` received from a peer is discarded without allocating RIB entries or modifying routing state, with a single warning logged per session.
- **Session**: `corebgp` rejects unknown peer IPs and mismatched remote ASNs, and `service/bgp` rejects sessions with no mutually supported unicast address family (`Unsupported Capability`).

## Use cases and router integration notes

- **Policy-based gateway routing (such as MikroTik RouterOS, FRR, BIRD, OpenWrt)**: keep GeoIP or custom prefix lists in `sing-box` (`local` or `remote` rule-sets), let `sing-box` handle periodic updates and caching, and push canonical prefix deltas to the router over eBGP or iBGP without maintaining external address-list sync scripts.
- **Router-controlled next-hop**: when the router overrides gateway selection in its own inbound BGP filter (for example, `set gw <container-veth-ip>; accept` on RouterOS), you may omit `next_hop` on IPv4 peers; `sing-box` sends a valid RFC 4271 `NEXT_HOP` using `local_address` or `router_id` so the peer accepts the `UPDATE` cleanly.
- **FakeIP advertisement**: combine `rule_set` with `"prefixes": ["198.18.0.0/15"]` so the router forwards both FakeIP traffic and selected direct-IP ranges to the gateway.
- **Shared snapshots across multiple peers**: peers that share the same prefix sources, exclusions, families, and safety limits reference one immutable `*prefixSnapshot` in memory.

## Limitations

1. **`ExtractIPSet()` semantics**: `service/bgp` uses upstream `adapter.RuleSet.ExtractIPSet()`, the same method `tun.route_address_set` uses. It extracts all destination `ip_cidr` / binary `IPSet` entries from headless rules regardless of non-IP conditions (`domain`, `port`, `process_name`) or `invert: true`. When `RuleSetMetadata.ContainsNonIPCIDRRule` is true, `service/bgp` logs a warning. Use pure IP rule-sets (such as GeoIP `.srs` files) for BGP announcements.
2. **4-octet ASN required**: `corebgp` requires peers to advertise the RFC 6793 4-octet AS capability in `OPEN`. Modern speakers (RouterOS v6/v7, FRR, BIRD, GoBGP, IOS-XR, Junos) enable this by default.
3. **No Route Refresh (RFC 2918) or Graceful Restart helper**: the service does not advertise Route Refresh or Graceful Restart capabilities; reconnecting peers receive a full table sync and End-of-RIB automatically.
4. **Build tags compared to official musl release**: the source build uses `release/DEFAULT_BUILD_TAGS_OTHERS` plus `with_bgp` with `CGO_ENABLED=0` (fully static Linux ARM64 ELF). It omits `with_naive_outbound`, which requires the Chromium `cronet-go` C toolchain.
5. **Upstream `corebgp` fork dependency**: until the keepalive manager shutdown race fix (`jwhited/corebgp#70`) and zero-hold-time timer fix are merged and released upstream in `jwhited/corebgp`, this build pins `github.com/jwhited/corebgp` via a Go `replace` directive to `github.com/vlsi/corebgp v0.8.6-0.20261225223830-4dca694abaac` (`vlsi/fixes`). Upstreaming `service/bgp` to `SagerNet/sing-box` should target the upstream `corebgp` release containing those fixes (because `go.mod` `replace` directives are not usable in upstream `sing-box` for `go install`).

## Reproducible build and tests

Standard build (`Dockerfile` / `./build-image.sh`) is unchanged.

Run stub build check, Linux ARM64 cross-compile check, `corebgp` fork tests, and the full BGP unit and local-peer integration suite under `-race`:

```sh
./bgp/test.sh
```

Set `SING_BOX_SRC=/path/to/SagerNet/sing-box` to reuse a local upstream checkout (read-only via `git archive v1.14.11`) instead of cloning from GitHub, and optionally `SING_BOX_BGP_TEST_SRS=/path/to/geoip.srs` to verify a full round-trip against a real `.srs` file.

Build a reproducible static Linux ARM64 binary (default `GOOS=linux GOARCH=arm64 CGO_ENABLED=0`):

```sh
./bgp/build-binary.sh
```

Build the ARM64 RouterOS container image with `with_bgp` and verify it with the gateway smoke test:

```sh
./build-bgp-image.sh
./tests/gateway.sh sing-box-routeros:bgp-build
```

## Memory overhead measurements

### Platform, dataset, and methodology

- **Host platform**: Apple Silicon `darwin/arm64`, Go `go1.27.1`, `sing-box` `v1.14.11` (`dd41fd809165ededc39f55d8017713cc7a223b30`) with `corebgp v0.8.5`.
- **Public dataset**: `geoip-ru.srs` from `runetfreedom/russia-v2ray-rules-dat` (SHA-256 `126a864b219e39f2e12c00f60b5b4dc0a7cbf607441d11afaf6ab60ddd572b7e`, 107,096 bytes on disk), which contains **13,315 IPv4 prefixes** (9,985 merged `netipx.IPRange`s) and **12,222 IPv6 prefixes** (9,984 merged `netipx.IPRange`s), for **25,537 prefixes** (19,969 ranges) total.
- **Process isolation**: `TestBGPMemoryMeasurement` runs the test BGP peer in the parent process and spawns a fresh child OS process (`TestBGPMemoryChild`) for each scenario. The child process contains only `sing-box`, excludes the test peer's RIB and sockets, keeps the rule-set resident via a `route.rules` reference in every scenario (so baseline and BGP hold the exact same loaded rule-set), and samples `runtime.MemStats` before GC, after `runtime.GC()` + `debug.FreeOSMemory()`, and OS RSS (`ps -o rss=` / `getrusage.Maxrss`) before counting ranges/prefixes.
- **Exact allocation attribution**: a separate child pass sets `runtime.MemProfileRate = 1` so `go tool pprof` reports exact live bytes per allocation site without 512 KiB sampling noise (kept separate from the RSS/Heap table below).

Reproduce locally:

```sh
./bgp/measure-memory.sh /path/to/geoip-ru.srs /tmp/sb-bgp-profiles
go tool pprof -top -inuse_space -base /tmp/sb-bgp-profiles/exact_geoip_no_bgp.heap.pprof \
    /tmp/sb-bgp-profiles/exact_geoip_bgp_active_peer.heap.pprof
```

### Measured results

| Scenario | Ranges | Announced routes | Pre-GC HeapAlloc | Post-GC HeapAlloc | Heap delta vs no-BGP | HeapInuse | Current RSS | RSS delta vs no-BGP | Goroutines |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `baseline_1prefix_no_bgp` | 1 | 0 | 1.16 MiB | 1.10 MiB | — | 2.08 MiB | 27.61 MiB | — | 6 |
| `baseline_1prefix_bgp_active_peer` | 1 | 1 IPv4 | 1.19 MiB | 1.12 MiB | **+17.7 KB** | 2.36 MiB | 28.52 MiB | +0.91 MiB | 12 |
| `synth_1000_no_bgp` | 1,000 | 0 | 1.19 MiB | 1.16 MiB | — | 2.22 MiB | 27.75 MiB | — | 6 |
| `synth_1000_bgp_active_peer` | 1,000 | 1,000 IPv4 | 1.24 MiB | 1.18 MiB | **+23.7 KB** | 2.38 MiB | 28.86 MiB | +1.11 MiB | 12 |
| `synth_10000_no_bgp` | 10,000 | 0 | 1.67 MiB | 1.65 MiB | — | 2.62 MiB | 30.09 MiB | — | 6 |
| `synth_10000_bgp_active_peer` | 10,000 | 10,000 IPv4 | 1.77 MiB | 1.72 MiB | **+75.4 KB** | 2.84 MiB | 31.45 MiB | +1.36 MiB | 12 |
| `geoip_no_bgp` (`ru.srs`) | 19,969 | 0 | 2.24 MiB | 2.22 MiB | — | 3.17 MiB | 32.09 MiB | — | 6 |
| `geoip_bgp_no_peer` (`ru.srs`, passive) | 19,969 | 0 (13,315 ready) | 2.34 MiB | 2.30 MiB | **+86.6 KB** | 3.29 MiB | 32.89 MiB | +0.80 MiB | 9 |
| `geoip_bgp_active_peer` (`ru.srs`, IPv4) | 19,969 | 13,315 IPv4 | 2.42 MiB | 2.31 MiB | **+90.6 KB** | 3.37 MiB | 32.78 MiB | +0.69 MiB | 12 |
| `geoip_bgp_dualstack_active_peer` (`ru.srs`, v4+v6) | 19,969 | 13,315 v4 + 12,222 v6 | 2.71 MiB | 2.52 MiB | **+311.5 KB** | 3.50 MiB | 33.42 MiB | +1.33 MiB | 12 |
| `geoip_bgp_after_update` (`ru.srs`, +100/-100 IPv4) | 19,996 | 13,315 IPv4 | 3.61 MiB | 2.31 MiB | **+97.0 KB** | 3.37 MiB | 36.84 MiB | +4.75 MiB | 12 |

### Fixed cost vs per-route cost and dominating structures

Exact `MemProfileRate = 1` heap profiles (`exact_geoip_no_bgp.heap.pprof` vs `exact_geoip_bgp_active_peer.heap.pprof`) show:

1. **Dominant structure in `sing-box` itself (unchanged by BGP)**: `github.com/sagernet/sing-box/common/srs.readIPSet` holds **1,144.13 KB** (`1.12 MiB`, `85.6%` of live heap without BGP) for the 19,969 `netipx.IPRange` entries (`48` bytes each plus slice overhead).
2. **Does the BGP library duplicate prefixes?** **No.** `github.com/jwhited/corebgp` holds **~6.8 KB total** across `Server`, `peer`, and `fsm` structs (`corebgp.newPeer` 1.26 KB, `corebgp.(*fsm).run` 2.80 KB, `corebgp.(*Server).Serve` 1.09 KB, `corebgp.(*fsm).established` 0.88 KB, `corebgp.(*peer).run` 0.77 KB), with **0 bytes per prefix**.
3. **Fixed BGP overhead (independent of route count)**:
   - Go heap: **~17.7 KB** (`+131` objects) per active peer, including a single reusable `4.00 KB` UPDATE wire packing buffer in `peerController.runSession` and `~6.8 KB` for `corebgp`.
   - Goroutines / stacks: **+6 goroutines** (`+32–64 KB` stack) for an active peer (`+3` when no peer is connected).
   - RSS: **~0.7–1.0 MiB** (OS page granularity, goroutine stacks, and TCP/runtime overhead).
4. **Route-dependent BGP overhead**:
   - `service/bgp.buildPrefixSnapshot` holds **72.05 KB** for 13,315 IPv4 prefixes (`13,315 × 5` bytes = `66,575` bytes in a single pointer-free `[]ipv4Prefix` slice rounded to a 72 KiB Go span; **~5.5 B/prefix**).
   - Dual-stack adds `12,222 × 17` bytes (`~208 KB`) in a pointer-free `[]ipv6Prefix` slice (**~18 B/IPv6 prefix**).
   - Both slices contain no pointers, so Go's GC marks them `noscan` and skips scanning them. Multiple peers sharing the same prefix source share one snapshot pointer.
5. **Transient update cost**: during a live `.srs` reload, pre-GC `HeapAlloc` rises by **+1.25 MiB** (`2.42 MiB -> 3.61 MiB`), dominated by `LocalRuleSet.reloadFile()` decoding the new `1.14 MiB` `netipx.IPSet` before atomically replacing the old one; `service/bgp` adds only ~72 KB for the replacement `prefixSnapshot` and streams the delta via a zero-allocation two-pointer scan. After GC, `HeapAlloc` returns to **2.31 MiB** (within 6.4 KB of pre-update steady state).
6. **Binary size overhead (`GOOS=linux GOARCH=arm64 CGO_ENABLED=0`)**:
   - Without `with_bgp`: `66,191,484` bytes (`63.13 MiB`)
   - With `with_bgp`: `66,322,556` bytes (`63.25 MiB`, **+131,072 bytes / +128 KiB / +0.20%**)
   - Three consecutive builds (two via `go mod download` and one via `COREBGP_SRC`) produced identical SHA-256 `87d7d8cdf128dec85f0d4795c17e9544bfd86a2db0d9690e26bb23089f78345a`.

### Measurement limitations

- Measurements were collected on `darwin/arm64` inside a Go test binary (`bgp.test`), so absolute baseline RSS (~28–33 MiB) reflects the macOS test binary and macOS `MADV_FREE` page retention (which keeps freed Go pages counted in RSS after an update spike until OS memory pressure, as seen in `geoip_bgp_after_update`'s 36.84 MiB RSS vs 2.31 MiB post-GC `HeapAlloc`). On Linux ARM64 (RB5009 / Alpine musl) with `sing-box` alone and `MADV_DONTNEED`, absolute baseline RSS will differ, while Go heap deltas (`~18 KB` fixed + `~5.5 B/IPv4` + `~18 B/IPv6`) are architecture-independent on 64-bit platforms.
- Docker was not running on the measurement host, so `Dockerfile.bgp` was verified through `bgp/build-binary.sh` (`GOOS=linux GOARCH=arm64 CGO_ENABLED=0`) rather than `docker build` / `tests/gateway.sh`.
