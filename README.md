# sing-box for MikroTik RouterOS

Use an ARM64 MikroTik router such as the RB5009 as a sing-box gateway for selected LAN traffic. RouterOS sends that traffic to the container. Inside the container, iptables-legacy redirects forwarded IPv4 TCP to port `12345`, and sing-box handles UDP through the TUN interface. You supply the proxy configuration and credentials.

## Install on RouterOS

The router needs the `container` package, container support enabled in device mode, and a VETH that gives the container an IPv4 default route. For first-time setup, follow the [MikroTik container guide](https://manual.mikrotik.com/docs/containers/).

1. Download the standard ARM64 TAR or the `-bgp-arm64.tar` for [BGP announcements](docs/bgp.md) and its `.sha256` file from the [latest release](https://github.com/vlsi/sing-box-routeros/releases/latest) into the same directory. Run `sha256sum -c` with the checksum filename and confirm the TAR reports `OK`.
2. Prepare your `config.json` with an IPv4 [redirect inbound](https://sing-box.sagernet.org/configuration/inbound/redirect/) listening on `0.0.0.0:12345`. On the [TUN inbound](https://sing-box.sagernet.org/configuration/inbound/tun/), set `auto_route` to `true` and `auto_redirect` to `false`.
3. Upload the TAR to the router and import it in **Container**. Select the VETH and mount the directory containing `config.json`, credentials, and referenced rule sets at `/etc/sing-box`. Mount a writable, persistent directory at `/var/lib/sing-box` to retain state such as `cache.db` across image upgrades.
4. Start the container. Route the intended client traffic to its VETH IP address in RouterOS. From a selected client, check both a TCP connection and UDP traffic that your configuration sends through the gateway.

## Update sing-box

With the [Renovate GitHub App](https://github.com/apps/renovate) enabled for the repository, Renovate opens a PR for the latest stable sing-box release with a Linux ARM64 musl archive. It updates the version and the archive’s SHA-256 together. Patch and minor updates merge automatically after the required `ARM64 gateway` check passes. Major updates require a manual merge. Renovate updates only the standard image. Before releasing, update `bgp/sing-box.env` and port the patch in `bgp/upstream/patch/` to the same version. The release workflow checks that the versions match. Then [publish a release](#publish-a-release) when you are ready to distribute the image.

## Publish a release

Run [Release RouterOS image](https://github.com/vlsi/sing-box-routeros/actions/workflows/release.yml) from `main`. Choose revision `1` for the first image of a sing-box version (`v1.14.11`, for example). To publish packaging changes for that same version, choose the next revision (`v1.14.11-r2`).

The workflow publishes both ARM64 images to GHCR and attaches each TAR and its SHA-256 checksum to the [GitHub release](https://github.com/vlsi/sing-box-routeros/releases).

| Variant | GHCR image | RouterOS archive |
| --- | --- | --- |
| Standard | `ghcr.io/vlsi/sing-box-routeros:v1.14.11` | `sing-box-routeros-v1.14.11-arm64.tar` |
| BGP | `ghcr.io/vlsi/sing-box-routeros:v1.14.11-bgp` | `sing-box-routeros-v1.14.11-bgp-arm64.tar` |

For revision 2 the BGP tag is `v1.14.11-r2-bgp`. If publication fails while the release is a draft, retry from the same commit with the same revision.

## Build locally

From the repository root, build and test with Docker on ARM64 or with ARM64 emulation:

```sh
./build-image.sh
./tests/gateway.sh sing-box-routeros:build
```

The build checks the sing-box version and iptables extension. The gateway test needs `/dev/net/tun` and `NET_ADMIN` in the container. It checks that sing-box returns a FakeIP address and that the TUN interface and TCP redirect rule are present.

## BGP rule-set announcer variant

An optional build variant adds an announce-only `bgp` service (`-tags with_bgp`) to `sing-box` 1.14.11 so `sing-box` can advertise IP prefixes from loaded rule-sets directly to BGP peers while keeping the standard `Dockerfile` and `./build-image.sh` build unchanged. See [docs/bgp.md](docs/bgp.md) for the configuration format, reproducible build and test scripts, limitations, and measured memory overhead.
