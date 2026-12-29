# syntax=docker/dockerfile:1

FROM golang:1.27-alpine AS builder

WORKDIR /src
COPY go.mod ./
COPY cmd ./cmd
COPY internal ./internal
COPY pkg ./pkg

RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/aegisztna-gateway ./cmd/gateway && \
    CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/aegisztna-client ./cmd/client

FROM alpine:3.20

RUN apk add --no-cache bash ca-certificates iproute2 iptables

COPY --from=builder /out/aegisztna-gateway /usr/local/bin/aegisztna-gateway
COPY --from=builder /out/aegisztna-client /usr/local/bin/aegisztna-client
COPY scripts/setup_linux_tun.sh /usr/local/bin/setup_linux_tun.sh
COPY deploy/aegisztna/policies.example.json /etc/aegisztna/policies.example.json

RUN chmod +x /usr/local/bin/setup_linux_tun.sh && \
    mkdir -p /etc/aegisztna /var/lib/aegisztna

EXPOSE 8443/tcp
EXPOSE 8444/udp

ENTRYPOINT ["/usr/local/bin/aegisztna-gateway"]
CMD ["-listen", ":8443", "-tunnel", ":8444", "-cert", "/etc/aegisztna/gateway.crt", "-key", "/etc/aegisztna/gateway.key", "-ca", "/etc/aegisztna/ca.crt", "-lease-key", "/var/lib/aegisztna/lease.key", "-policy-file", "/etc/aegisztna/policies.json"]
