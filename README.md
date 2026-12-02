# sing-box for MikroTik RouterOS

This Linux ARM64 image runs sing-box on routers such as the RB5009. The entrypoint redirects forwarded IPv4 TCP to port 12345 with iptables-legacy. UDP uses the TUN routes in your sing-box configuration.

## Install on RouterOS

Download the ARM64 Docker archive and its SHA-256 file from [GitHub Releases](https://github.com/vlsi/sing-box-routeros/releases). Verify the archive with `sha256sum -c <archive>.sha256`, upload the TAR to the router, and import it through the RouterOS Container menu. Each release also lists its versioned GHCR image.

Use a VETH with an IPv4 default route and mount the following directories:

| Container path | Contents |
| --- | --- |
| `/etc/sing-box` | Your `config.json` and any local rule sets it references |
| `/var/lib/sing-box` | Writable persistent state, including `cache.db` when file caching is enabled |

Configure an IPv4 `redirect` inbound listening on `0.0.0.0:12345`. For a TUN gateway, enable `auto_route`, leave `auto_redirect` off, and route the intended client traffic to the container in RouterOS. Keep VPN credentials in the mounted configuration.

## Update sing-box

Give the [Renovate GitHub App](https://github.com/apps/renovate) access to this repository. It proposes the latest stable upstream release and the SHA-256 of its Linux ARM64 musl archive together in one PR. Renovate enables GitHub auto-merge for stable patch and minor updates. Major updates require a manual merge. Publishing a release is a separate manual step.

The required ARM64 gateway check starts the image, queries DNS for a FakeIP address, and checks the TUN interface and TCP redirect rule.

## Publish a release

From **Actions → Release RouterOS image → Run workflow**, choose `main`. Revision `1` publishes `v<sing-box-version>`. To publish a packaging change for the same upstream version, use revision `2` or higher, which adds `-r2`, `-r3`, and so on.

The workflow pushes the versioned image to GHCR and publishes a GitHub Release with the Docker TAR and its SHA-256 file. A failed publication can be retried from the same commit while its release is a draft.

## Build locally

Run `./build-image.sh` on an ARM64 Docker host or a host with ARM64 emulation. The script builds `sing-box-routeros:build` and checks the packaged binary version and iptables extension.
