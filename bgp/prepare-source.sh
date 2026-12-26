#!/bin/sh
set -eu

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
# shellcheck source=bgp/sing-box.env
. "$script_dir/sing-box.env"

if [ $# -lt 1 ]; then
    echo "Usage: $0 <output-dir>" >&2
    exit 1
fi

out_dir=$1
if [ -e "$out_dir" ]; then
    rm -rf "$out_dir"
fi
mkdir -p "$out_dir"

if [ -n "${SING_BOX_SRC:-}" ]; then
    actual_commit=$(git -C "$SING_BOX_SRC" rev-parse "${SING_BOX_TAG}^{commit}")
    if [ "$actual_commit" != "$SING_BOX_COMMIT" ]; then
        echo "Expected ${SING_BOX_TAG} commit ${SING_BOX_COMMIT} in ${SING_BOX_SRC}, found ${actual_commit}" >&2
        exit 1
    fi
    git -C "$SING_BOX_SRC" archive "$SING_BOX_TAG" | tar -x -C "$out_dir"
else
    clone_dir=$(mktemp -d)
    trap 'rm -rf "$clone_dir"' EXIT
    git clone --depth 1 --branch "$SING_BOX_TAG" https://github.com/SagerNet/sing-box.git "$clone_dir/sing-box"
    actual_commit=$(git -C "$clone_dir/sing-box" rev-parse HEAD)
    if [ "$actual_commit" != "$SING_BOX_COMMIT" ]; then
        echo "Expected ${SING_BOX_TAG} commit ${SING_BOX_COMMIT}, found ${actual_commit}" >&2
        exit 1
    fi
    git -C "$clone_dir/sing-box" archive HEAD | tar -x -C "$out_dir"
fi

patch -d "$out_dir" -p1 -s < "$script_dir/upstream/patch/sing-box-v${SING_BOX_VERSION}.patch"

cp "$script_dir/upstream/option/bgp.go" "$out_dir/option/bgp.go"
cp "$script_dir/upstream/include/bgp.go" "$out_dir/include/bgp.go"
cp "$script_dir/upstream/include/bgp_stub.go" "$out_dir/include/bgp_stub.go"
cp "$script_dir/upstream/include/bgp_stub_test.go" "$out_dir/include/bgp_stub_test.go"
mkdir -p "$out_dir/service/bgp"
cp "$script_dir/upstream/service/bgp/"*.go "$out_dir/service/bgp/"
