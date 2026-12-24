ARG GO_IMAGE=golang:1.26.11-bookworm
ARG NODE_IMAGE=node:22-bookworm-slim
ARG RUST_IMAGE=rust:1.100.1-bookworm

FROM ${NODE_IMAGE} AS node-toolchain
FROM ${GO_IMAGE} AS go-toolchain

FROM ${RUST_IMAGE} AS builder

ARG APT_MIRROR=""
ARG GOPROXY="https://proxy.golang.org,direct"
ARG GOSUMDB="sum.golang.org"
ARG NPM_REGISTRY="https://registry.npmjs.org/"
ARG CARGO_SPARSE_INDEX=""

ENV PATH="/usr/local/go/bin:/usr/local/cargo/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin" \
    GOPROXY="${GOPROXY}" \
    GOSUMDB="${GOSUMDB}" \
    npm_config_registry="${NPM_REGISTRY}" \
    CI="true"

RUN --mount=type=secret,id=build_ca,target=/tmp/build-ca.pem,required=false \
    set -eux; \
    if [ -s /tmp/build-ca.pem ]; then \
        install -m 0644 /tmp/build-ca.pem \
            /usr/local/share/ca-certificates/agenticguard-build-ca.crt; \
        update-ca-certificates; \
    fi; \
    if [ -n "${APT_MIRROR}" ]; then \
        sed -i "s|http://deb.debian.org|${APT_MIRROR}|g" /etc/apt/sources.list.d/debian.sources; \
    fi; \
    apt-get update; \
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        ca-certificates \
        file \
        libappindicator3-dev \
        librsvg2-dev \
        libwebkit2gtk-4.1-dev \
        patchelf; \
    rm -rf /var/lib/apt/lists/*

RUN if [ -n "${CARGO_SPARSE_INDEX}" ]; then \
        mkdir -p "${CARGO_HOME}"; \
        printf '%s\n' \
            '[source.crates-io]' \
            'replace-with = "configured-sparse"' \
            '[source.configured-sparse]' \
            "registry = \"${CARGO_SPARSE_INDEX}\"" \
            >"${CARGO_HOME}/config.toml"; \
    fi

COPY --from=node-toolchain /usr/local/ /usr/local/
COPY --from=go-toolchain /usr/local/go /usr/local/go

WORKDIR /src
COPY . .

# The build context must contain source only. Dependency installation below
# starts from an empty project dependency tree even when the checkout has local
# node_modules, Rust target, or binary directories.
RUN set -eux; \
    test ! -e desktop/node_modules; \
    test ! -e desktop/src-tauri/target; \
    test ! -e bin/guard; \
    go version; \
    node --version; \
    cargo --version; \
    go mod download; \
    npm --prefix desktop ci --no-audit --no-fund; \
    cargo fetch --locked --manifest-path desktop/src-tauri/Cargo.toml

RUN AGENTICGUARD_OUTPUT_DIR=/out ./scripts/package.sh --platform linux

FROM scratch AS artifacts

COPY --from=builder /out/ /
