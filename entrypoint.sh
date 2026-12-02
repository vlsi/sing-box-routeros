#!/bin/sh
set -eu

for arg do
    if [ "$arg" = run ]; then
        interface=$(ip -4 route show table main default | awk '{for (i=1; i<NF; i++) if ($i=="dev") {print $(i+1); exit}}')
        if [ -z "$interface" ]; then
            echo "Missing IPv4 default route for the container TCP redirect" >&2
            exit 1
        fi
        redirect_tcp() {
            iptables-legacy -t nat "$1" PREROUTING -i "$interface" -p tcp \
                -m addrtype ! --src-type LOCAL ! --dst-type LOCAL -j REDIRECT --to-ports 12345
        }
        redirect_tcp -C 2>/dev/null || redirect_tcp -A
        break
    fi
done
exec sing-box "$@"
