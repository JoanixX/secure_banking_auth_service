FROM rust:1-slim-bookworm AS builder

WORKDIR /app

# Dependencies are compiled against the manifest alone first, so editing source
# does not invalidate that layer.
COPY Cargo.toml Cargo.lock ./
RUN mkdir -p src && echo "fn main() {}" > src/main.rs && touch src/lib.rs
RUN cargo build --release --locked

COPY src ./src
# `sqlx::migrate!` reads this directory at compile time and embeds the files in
# the binary, so the migrations have to be present for the build, not just at
# run time.
COPY migrations ./migrations
RUN touch src/main.rs src/lib.rs
RUN cargo build --release --locked

FROM debian:bookworm-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Nothing in the service needs root, and a compromise of the process should not
# start as one.
RUN useradd --create-home --user-group appuser

COPY --from=builder /app/target/release/secure_auth_service /usr/local/bin/secure_auth_service

USER appuser
EXPOSE 3000

CMD ["secure_auth_service"]
