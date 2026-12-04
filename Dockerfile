# syntax=docker/dockerfile:1
# API: imagem de produção (só Postgres), para linux/amd64 e linux/arm64.
# Build a partir da raiz do repositório:  docker build -t template-api .
#
# Compilação CRUZADA: o estágio de build roda na arquitetura da máquina que compila
# ($BUILDPLATFORM) e gera o binário da arquitetura pedida ($TARGETARCH). Assim o CI (x86)
# monta a imagem ARM (ex.: VMs Ampere) em minutos, sem emular ARM (levaria quase uma hora).
# Funciona porque o binário só com Postgres é Rust puro: o único código C do projeto é o
# SQLite embutido, que não entra nesta imagem. Se entrar uma dependência com C, o
# compilador cruzado instalado abaixo já cobre.

FROM --platform=$BUILDPLATFORM rust:1-slim-trixie AS build
ARG BUILDARCH
ARG TARGETARCH
WORKDIR /src
# Arquitetura do Docker → alvo do Rust e prefixo do gcc (usado só como linker, com a libc da arquitetura alvo).
RUN set -eu; \
    case "$TARGETARCH" in \
      amd64) triple=x86_64-unknown-linux-gnu; gcc=x86_64-linux-gnu-gcc; pkg="gcc-x86-64-linux-gnu libc6-dev-amd64-cross" ;; \
      arm64) triple=aarch64-unknown-linux-gnu; gcc=aarch64-linux-gnu-gcc; pkg="gcc-aarch64-linux-gnu libc6-dev-arm64-cross" ;; \
      *) echo "arquitetura sem suporte: $TARGETARCH" >&2; exit 1 ;; \
    esac; \
    if [ "$BUILDARCH" != "$TARGETARCH" ]; then \
      apt-get update && apt-get install -y --no-install-recommends $pkg && rm -rf /var/lib/apt/lists/*; \
    fi; \
    rustup target add "$triple"; \
    echo "$triple" > /triple; echo "$gcc" > /linker
COPY . .
# Os caches do cargo ficam entre builds; o binário é copiado para fora do cache no mesmo passo.
# "locked": as duas arquiteturas podem compilar ao mesmo tempo e dividem o mesmo cache.
RUN --mount=type=cache,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,target=/src/target,sharing=locked \
    set -eu; triple="$(cat /triple)"; \
    linker_var="CARGO_TARGET_$(echo "$triple" | tr 'a-z-' 'A-Z_')_LINKER"; \
    export "$linker_var=$(cat /linker)"; \
    cargo build --release --locked --target "$triple" -p app --no-default-features --features postgres \
    && cp "target/$triple/release/template-api" /template-api

FROM debian:trixie-slim AS runtime
# Usuário sem privilégios; curl só para o HEALTHCHECK.
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --no-create-home app
COPY --from=build /template-api /usr/local/bin/template-api
USER app
ENV PORT=8080 RUST_LOG=info
EXPOSE 8080
HEALTHCHECK --interval=15s --timeout=3s --start-period=20s --retries=5 \
    CMD curl -fsS http://127.0.0.1:8080/health || exit 1
ENTRYPOINT ["template-api"]
