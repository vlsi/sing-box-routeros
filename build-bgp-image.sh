#!/bin/sh
set -eu

# shellcheck source=bgp/sing-box.env
. ./bgp/sing-box.env

image=${1:-sing-box-routeros:bgp-build}
docker build --platform linux/arm64 --file Dockerfile.bgp --tag "$image" .

version_out=$(docker run --rm "$image" version)
actual=$(printf '%s\n' "$version_out" | awk '/^sing-box version / {print $3}')
if [ -z "$SING_BOX_VERSION" ] || [ "$actual" != "$SING_BOX_VERSION" ]; then
    echo "Expected sing-box $SING_BOX_VERSION in $image, found '$actual'" >&2
    exit 1
fi
if ! printf '%s\n' "$version_out" | grep -Eq '^Tags: .*\bwith_bgp\b'; then
    echo "Expected with_bgp build tag in $image version output:" >&2
    printf '%s\n' "$version_out" >&2
    exit 1
fi
docker run --rm --entrypoint sh "$image" -ec '
    iptables-legacy --version
    test -r /usr/lib/xtables/libxt_addrtype.so
'
