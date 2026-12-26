#!/bin/sh
set -eu

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)

if [ -n "${SING_BOX_BGP_TEST_SRS:-}" ]; then
    case "$SING_BOX_BGP_TEST_SRS" in
        /*) ;;
        *) SING_BOX_BGP_TEST_SRS="$PWD/$SING_BOX_BGP_TEST_SRS" ;;
    esac
    export SING_BOX_BGP_TEST_SRS
fi

work_dir=$(mktemp -d)
trap 'rm -rf "$work_dir"' EXIT

"$script_dir/prepare-source.sh" "$work_dir/sing-box"

(
    cd "$work_dir/sing-box"

    echo "=== Verify stub build and test (without with_bgp) ==="
    go build ./include ./option
    go test -v -count=1 -run '^TestBGPServiceStub_' ./include

    echo "=== Verify Linux ARM64 cross-compile (with_bgp) ==="
    CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -tags with_bgp ./service/bgp ./include ./option

    echo "=== Run corebgp fork tests with race detector ==="
    set --
    if [ "$(uname -s)" = Linux ]; then
        skip=$(go run "$script_dir/check_tcp_md5_linux.go")
        if [ -n "$skip" ]; then
            set -- "$skip"
        fi
    fi
    # corebgp's TCP MD5 test uses net.Listen, which defaults to MPTCP on Go 1.24+.
    GODEBUG="${GODEBUG:+$GODEBUG,}multipathtcp=0" go test -race -v -shuffle=on -count=1 "$@" github.com/jwhited/corebgp

    echo "=== Run full BGP unit and local-peer integration tests with race detector ==="
    go test -race -v -shuffle=on -count=1 -tags with_bgp ./service/bgp/...
)
