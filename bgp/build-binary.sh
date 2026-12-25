#!/bin/sh
set -eu

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
# shellcheck source=bgp/sing-box.env
. "$script_dir/sing-box.env"

output=${1:-"$PWD/dist/sing-box-${SING_BOX_VERSION}-bgp-linux-arm64"}
target_os=${GOOS:-linux}
target_arch=${GOARCH:-arm64}
cgo_enabled=${CGO_ENABLED:-0}
include_bgp=${INCLUDE_BGP:-1}

work_dir=$(mktemp -d)
trap 'rm -rf "$work_dir"' EXIT

"$script_dir/prepare-source.sh" "$work_dir/sing-box"

default_tags=$(cat "$work_dir/sing-box/release/DEFAULT_BUILD_TAGS_OTHERS")
if [ "$include_bgp" = "1" ]; then
    build_tags="${default_tags},with_bgp"
else
    build_tags="$default_tags"
fi
if [ -n "${EXTRA_BUILD_TAGS:-}" ]; then
    build_tags="${build_tags},${EXTRA_BUILD_TAGS}"
fi
ldflags_shared=$(cat "$work_dir/sing-box/release/LDFLAGS")

mkdir -p "$(dirname -- "$output")"
case "$output" in
    /*) abs_output=$output ;;
    *) abs_output="$PWD/$output" ;;
esac

(
    cd "$work_dir/sing-box"
    CGO_ENABLED="$cgo_enabled" GOOS="$target_os" GOARCH="$target_arch" \
        go build -trimpath \
        -tags "$build_tags" \
        -ldflags "-X 'github.com/sagernet/sing-box/constant.Version=${SING_BOX_VERSION}' ${ldflags_shared} -s -w -buildid=" \
        -o "$abs_output" \
        ./cmd/sing-box
)

echo "Built $abs_output (GOOS=${target_os} GOARCH=${target_arch} CGO_ENABLED=${cgo_enabled} with_bgp=${include_bgp})"
