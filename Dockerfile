FROM golang:1.27.4-alpine AS builder

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .

# nf-agent, the collector run on Linux SSH targets, for each architecture
# it goes to, embedded into net-finder (internal/agentbin). `make agents`
# does the same.
RUN for a in amd64 arm64 arm; do \
        GOOS=linux GOARCH=$a GOARM=7 CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" \
            -o internal/agentbin/bin/nf-agent-linux-$a ./cmd/nf-agent || exit 1; \
    done

ARG VERSION=dev
RUN CGO_ENABLED=0 go build -ldflags "-s -w -X main.version=${VERSION}" -o /net-finder ./cmd/net-finder

FROM alpine:latest

# nft is how the scan takes its own source port out of connection tracking.
RUN apk add --no-cache nftables

COPY --from=builder /net-finder /usr/local/bin/net-finder

EXPOSE 9090

ENTRYPOINT ["net-finder"]
