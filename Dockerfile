# syntax=docker/dockerfile:1
#
# Multi-arch images for Wayline. Build and push both architectures with:
#
#   docker buildx build --platform linux/amd64,linux/arm64 --target server -t REGISTRY/wayline-server:TAG --push .
#   docker buildx build --platform linux/amd64,linux/arm64 --target agent  -t REGISTRY/wayline-agent:TAG  --push .
#
# The web and Go stages always run on the build host's own architecture
# (BUILDPLATFORM) and cross-compile, so arm64 images need no emulation.

# ---- web-build: React UI -> internal/web/dist ------------------------------
FROM --platform=$BUILDPLATFORM node:22-alpine AS web-build
RUN corepack enable && corepack prepare pnpm@10 --activate
WORKDIR /src/web
COPY web/package.json web/pnpm-lock.yaml ./
RUN --mount=type=cache,target=/root/.local/share/pnpm/store \
    pnpm install --frozen-lockfile
COPY web/ ./
# vite.config.ts writes to ../internal/web/dist.
RUN pnpm build

# ---- go-base: module download shared by both binaries ----------------------
FROM --platform=$BUILDPLATFORM golang:1.26-alpine AS go-base
WORKDIR /src
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY . .

# ---- server: Go binary with the UI embedded --------------------------------
FROM go-base AS server-build
ARG TARGETOS
ARG TARGETARCH
COPY --from=web-build /src/internal/web/dist/ ./internal/web/dist/
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath -ldflags "-s -w" -o /out/wayline-server ./cmd/wayline-server
# Writable data directory owned by the distroless nonroot uid.
RUN mkdir -p /out/data

FROM gcr.io/distroless/static-debian12:nonroot AS server
COPY --from=server-build /out/wayline-server /usr/local/bin/wayline-server
COPY --from=server-build --chown=65532:65532 /out/data /data
USER 65532:65532
WORKDIR /data
EXPOSE 8470
VOLUME ["/data"]
ENTRYPOINT ["/usr/local/bin/wayline-server"]
CMD ["-config", "/etc/wayline/server.yaml"]

# ---- agent: static host agent ----------------------------------------------
FROM go-base AS agent-build
ARG TARGETOS
ARG TARGETARCH
ARG VERSION=dev
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/wayline-agent ./cmd/wayline-agent
RUN mkdir -p /out/spool

FROM gcr.io/distroless/static-debian12:nonroot AS agent
COPY --from=agent-build /out/wayline-agent /usr/local/bin/wayline-agent
COPY --from=agent-build --chown=65532:65532 /out/spool /var/lib/wayline-agent/spool
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/wayline-agent"]
CMD ["-config", "/etc/wayline/agent.yaml"]

# ---- plugins: contrib plugins (loki-goflow2, cadastre, egressy, k8s, docker, crowdsec, cloudflare-waf, falco-rules, sigma-rules) ------------
FROM go-base AS plugins-build
ARG TARGETOS
ARG TARGETARCH
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath -ldflags "-s -w" -o /out/wayline-plugin-loki-goflow2 ./contrib/plugins/loki-goflow2 && \
    CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath -ldflags "-s -w" -o /out/wayline-plugin-cadastre ./contrib/plugins/cadastre && \
    CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath -ldflags "-s -w" -o /out/wayline-plugin-egressy ./contrib/plugins/egressy && \
    CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath -ldflags "-s -w" -o /out/wayline-plugin-k8s ./contrib/plugins/k8s && \
    CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath -ldflags "-s -w" -o /out/wayline-plugin-docker ./contrib/plugins/docker && \
    CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath -ldflags "-s -w" -o /out/wayline-plugin-crowdsec ./contrib/plugins/crowdsec && \
    CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath -ldflags "-s -w" -o /out/wayline-plugin-cloudflare-waf ./contrib/plugins/cloudflare-waf && \
    CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath -ldflags "-s -w" -o /out/wayline-plugin-falco-rules ./contrib/plugins/falco-rules && \
    CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath -ldflags "-s -w" -o /out/wayline-plugin-sigma-rules ./contrib/plugins/sigma-rules

FROM gcr.io/distroless/static-debian12:nonroot AS plugins
COPY --from=plugins-build /out/wayline-plugin-loki-goflow2 /usr/local/bin/wayline-plugin-loki-goflow2
COPY --from=plugins-build /out/wayline-plugin-cadastre /usr/local/bin/wayline-plugin-cadastre
COPY --from=plugins-build /out/wayline-plugin-egressy /usr/local/bin/wayline-plugin-egressy
COPY --from=plugins-build /out/wayline-plugin-k8s /usr/local/bin/wayline-plugin-k8s
COPY --from=plugins-build /out/wayline-plugin-docker /usr/local/bin/wayline-plugin-docker
COPY --from=plugins-build /out/wayline-plugin-crowdsec /usr/local/bin/wayline-plugin-crowdsec
COPY --from=plugins-build /out/wayline-plugin-cloudflare-waf /usr/local/bin/wayline-plugin-cloudflare-waf
COPY --from=plugins-build /out/wayline-plugin-falco-rules /usr/local/bin/wayline-plugin-falco-rules
COPY --from=plugins-build /out/wayline-plugin-sigma-rules /usr/local/bin/wayline-plugin-sigma-rules
USER 65532:65532
# No default entrypoint: pick a plugin binary as the command.
