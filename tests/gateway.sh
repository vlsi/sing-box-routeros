#!/bin/sh
set -eu

container=$(docker run --detach --cap-add NET_ADMIN --device /dev/net/tun \
    --volume "$PWD/tests/gateway.json:/etc/sing-box/config.json:ro" "$1")
trap 'docker rm --force "$container" >/dev/null' EXIT
for attempt in $(seq 1 15); do
    if docker exec "$container" nslookup -type=A client.example.test 127.0.0.1 2>/dev/null |
        grep -Eq '^Address: 198\.(18|19)\.'; then
        docker exec "$container" ip link show sb-test
        docker exec "$container" iptables-legacy -t nat -C PREROUTING -i eth0 -p tcp \
            -m addrtype ! --src-type LOCAL ! --dst-type LOCAL -j REDIRECT --to-ports 12345
        exit 0
    fi
    if [ "$(docker inspect --format '{{.State.Running}}' "$container")" != true ]; then break; fi
    sleep 1
done
docker logs "$container" >&2
echo 'The gateway did not return a FakeIP address for client.example.test' >&2
exit 1
