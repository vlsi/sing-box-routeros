FROM alpine:3.23 AS release
ARG SING_BOX_VERSION=1.14.11
ARG SING_BOX_DIGEST=sha256:e3baa266d0cdc3e893802c49464455fc043cf0e2712946ea438d01aad2a0624a
ADD --checksum=${SING_BOX_DIGEST} https://github.com/SagerNet/sing-box/releases/download/v${SING_BOX_VERSION}/sing-box-${SING_BOX_VERSION}-linux-arm64-musl.tar.gz /tmp/sing-box.tar.gz
RUN mkdir /release && tar -xzf /tmp/sing-box.tar.gz -C /release --strip-components=1

FROM alpine:3.23
LABEL org.opencontainers.image.source="https://github.com/vlsi/sing-box-routeros"
RUN apk add --no-cache ca-certificates iproute2 iptables iptables-legacy tzdata
COPY --from=release /release/sing-box /usr/local/bin/sing-box
COPY --from=release /release/LICENSE /usr/share/licenses/sing-box/LICENSE
COPY --chmod=755 entrypoint.sh /usr/local/bin/entrypoint.sh
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
CMD ["run", "-D", "/var/lib/sing-box", "-c", "/etc/sing-box/config.json"]
