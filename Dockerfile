# syntax=docker/dockerfile:1

FROM --platform=$BUILDPLATFORM golang:1.27-alpine AS base
RUN apk add --no-cache git
WORKDIR /src

# Development: source is bind-mounted over /src and air rebuilds on change.
# See docker-compose.dev.yml.
FROM base AS dev
RUN go install github.com/air-verse/air@v1.67.7
CMD ["air", "-c", ".air.toml"]

FROM base AS build
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download

COPY . .
ARG TARGETOS TARGETARCH
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    VERSION="$(git describe --tags --always --dirty 2>/dev/null || echo dev) ($(date -u +%Y-%m-%d))" && \
    CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags "-s -w -X 'main.version=${VERSION}'" -o /out/regauth ./cmd/regauth

FROM alpine:3.25 AS app
RUN apk add --no-cache ca-certificates tzdata \
    && adduser -D -H -u 10001 regauth \
    && mkdir /data && chown regauth:regauth /data
COPY --from=build /out/regauth /usr/local/bin/regauth

USER regauth
ENV REGAUTH_DATA_DIR=/data \
    REGAUTH_LISTEN=:8080
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s \
    CMD wget -q -O /dev/null http://127.0.0.1:8080/healthz || exit 1

ENTRYPOINT ["regauth"]
CMD ["serve"]
