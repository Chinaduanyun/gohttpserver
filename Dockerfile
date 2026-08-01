# syntax=docker/dockerfile:1
#
# One multi-stage Dockerfile replaces the old trio (Dockerfile /
# Dockerfile.alpine / Dockerfile.armhf). Cross compilation is done by Go
# itself, so a single file covers every architecture:
#
#   docker build -t gohttpserver .
#   docker buildx build --platform linux/amd64,linux/arm64 -t you/gohttpserver:latest --push .

# ---------------------------------------------------------------------------
# build
# ---------------------------------------------------------------------------
# --platform=$BUILDPLATFORM keeps the toolchain running natively; GOOS/GOARCH
# below pick the target. Nothing here ever needs qemu.
FROM --platform=$BUILDPLATFORM golang:1.26-alpine AS build

ARG TARGETOS
ARG TARGETARCH
ARG VERSION=docker

WORKDIR /src

# Dependencies first, so that a source-only change reuses this layer.
COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath -ldflags "-s -w -X main.VERSION=${VERSION}" -o /out/gohttpserver .

# The runtime filesystem layout is prepared here, on the native platform, so
# that the final stage contains no RUN at all - that is what lets
# `buildx --platform linux/arm64` work on an amd64 host without qemu.
RUN mkdir -p /rootfs/app/public

# ---------------------------------------------------------------------------
# runtime
# ---------------------------------------------------------------------------
FROM alpine:3

# uid/gid 10001 is unprivileged and, being numeric, needs no /etc/passwd entry.
# The old images all ran as root.
COPY --from=build --chown=10001:10001 /rootfs/app /app
COPY --from=build /out/gohttpserver /usr/local/bin/gohttpserver
# Only needed if you point --plistproxy at an https endpoint. The bundle is
# just text, so taking it from the build stage is architecture independent.
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt

# The web assets are compiled into the binary with go:embed, so unlike the old
# Dockerfiles there is no assets/ directory to copy here.

USER 10001:10001
WORKDIR /app
VOLUME /app/public
EXPOSE 8000

# /-/sysinfo needs no arguments and touches no disk. Note: if you start the
# container with --auth-type http this returns 401 and the check will fail;
# override or drop HEALTHCHECK in that case.
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD wget -q -O /dev/null http://127.0.0.1:8000/-/sysinfo || exit 1

ENTRYPOINT ["/usr/local/bin/gohttpserver", "--root=/app/public"]
CMD []
