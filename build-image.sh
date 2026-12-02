#!/bin/sh
set -eu

image=${1:-sing-box-routeros:build}
docker build --platform linux/arm64 --tag "$image" .
expected=$(sed -n 's/^ARG SING_BOX_VERSION=//p' Dockerfile)
actual=$(docker run --rm "$image" version | awk '/^sing-box version / {print $3}')
if [ -z "$expected" ] || [ "$actual" != "$expected" ]; then
    echo "Expected sing-box $expected in $image, found '$actual'" >&2
    exit 1
fi
docker run --rm --entrypoint sh "$image" -ec '
    iptables-legacy --version
    test -r /usr/lib/xtables/libxt_addrtype.so
'
