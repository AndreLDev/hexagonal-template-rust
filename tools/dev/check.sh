#!/usr/bin/env bash
# Formata (aplica cargo fmt), roda clippy -D warnings, compila com um banco só (sqlite, postgres)
# e roda todos os testes no Docker, com Postgres (não precisa de Rust nem de C++ na máquina).
# Uso (Git Bash): bash tools/dev/api-check.sh > check.log 2>&1
export PATH="$PATH:/c/Program Files/Docker/Docker/resources/bin"
export MSYS_NO_PATHCONV=1
# Raiz do repositório no formato do Windows (G:/...), que o Docker Desktop entende.
ROOT="$(cd "$(dirname "$0")/../.." && (pwd -W 2>/dev/null || pwd))"
docker network create tmpl-net >/dev/null 2>&1
docker rm -f tmpl-pg >/dev/null 2>&1
docker run -d --name tmpl-pg --network tmpl-net -e POSTGRES_PASSWORD=postgres postgres:17-alpine >/dev/null
sleep 4
docker run --rm --network tmpl-net \
  -e TEST_POSTGRES_URL=postgres://postgres:postgres@tmpl-pg:5432/postgres \
  -e RUSTFLAGS="-D warnings" \
  -v "$ROOT:/work" -v tmpl-cargo:/usr/local/cargo/registry -e CARGO_HTTP_TIMEOUT=30 -e CARGO_NET_RETRY=10 -v tmpl-target:/work/target \
  -w /work rust:1-slim-trixie \
  sh -c 'rustup component add rustfmt clippy >/dev/null 2>&1; cargo fmt --all && echo FMT_APPLIED && cargo clippy --workspace --all-features --all-targets -q -- -D warnings 2>&1 | head -80 && echo CLIPPY_DONE && for f in sqlite postgres; do cargo check -p app --no-default-features --features $f -q 2>&1 | head -20; done && echo FEATURES_DONE &&cargo test --workspace --all-features --no-fail-fast 2>&1 | grep -E "^test result|FAILED|panicked|^error|IGNORADO" | sort | uniq -c; echo DONE'
docker rm -f tmpl-pg >/dev/null 2>&1
