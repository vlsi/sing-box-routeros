#!/bin/sh
set -eu

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)

if [ $# -lt 1 ]; then
    echo "Usage: $0 <path-to-ruleset.srs> [profile-output-dir]" >&2
    exit 1
fi

srs_path=$1
profile_dir=${2:-}

work_dir=$(mktemp -d)
trap 'rm -rf "$work_dir"' EXIT

"$script_dir/prepare-source.sh" "$work_dir/sing-box"

(
    cd "$work_dir/sing-box"
    SING_BOX_BGP_MEM_SRS="$srs_path" \
    SING_BOX_BGP_MEM_PROFILE_DIR="$profile_dir" \
        go test -v -count=1 -tags with_bgp -run '^TestBGPMemoryMeasurement$' ./service/bgp/...
)
