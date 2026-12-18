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
ARG TARGETOS TARGETARCH
ENV CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH
COPY go.mod go.sum ./
# Download and compile dependencies in layers keyed only on go.mod/go.sum, so
# the layer cache (including CI's gha cache) carries them between builds and
# only regauth itself is compiled when the source changes. The package list
# is just the slow-to-build imports (mostly the pure-Go SQLite driver); it's
# best-effort, so a stale entry only makes builds slower, never broken.
RUN go mod download
RUN go build -trimpath modernc.org/sqlite github.com/go-sql-driver/mysql golang.org/x/crypto/bcrypt \
      github.com/golang-jwt/jwt/v5 github.com/coreos/go-oidc/v3/oidc golang.org/x/oauth2 || true

COPY . .
RUN VERSION="$(git describe --tags --always 2>/dev/null || echo dev) ($(date -u +%Y-%m-%d))" && \
    go build -trimpath -ldflags "-s -w -X 'main.version=${VERSION}'" -o /out/regauth ./cmd/regauth
# Licences of everything compiled into the binary. gocredits runs here, so it
# is built for the build platform rather than the target.
RUN mkdir /out/notices && GOOS= GOARCH= go tool gocredits . > /out/notices/CREDITS

FROM alpine:3.25 AS app
RUN apk add --no-cache ca-certificates tzdata \
    && adduser -D -H -u 10001 regauth \
    && mkdir /data && chown regauth:regauth /data
COPY --from=build /out/regauth /usr/local/bin/regauth
COPY --from=build /out/notices /notices

USER regauth
ENV REGAUTH_DATA_DIR=/data \
    REGAUTH_LISTEN=:8080
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s \
    CMD wget -q -O /dev/null http://127.0.0.1:8080/healthz || exit 1

ENTRYPOINT ["regauth"]
CMD ["serve"]
