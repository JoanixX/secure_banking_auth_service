# etapa de construcción (build stage)
FROM rust:1.75-slim-bookworm as builder

WORKDIR /usr/src/app

# copiamos solo los archivos de dependencias para cachear el build
COPY Cargo.toml Cargo.lock ./
# creamos un dummy main para compilar las dependencias
RUN mkdir src && echo "fn main() {}" > src/main.rs
RUN cargo build --release

# ahora copiamos el código real
COPY src ./src
COPY config ./config
# tocamos el main para forzar recompilación
RUN touch src/main.rs
RUN cargo build --release

# etapa final (runtime stage)
# usamos distroless o debian slim para seguridad (menos superficie de ataque)
FROM debian:bookworm-slim

# instalamos dependencias mínimas si fuera necesario (openssl, etc)
RUN apt-get update && apt-get install -y libssl-dev ca-certificates && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# copiamos el binario
COPY --from=builder /usr/src/app/target/release/secure_auth_service .
# copiamos la configuración
COPY config ./config

# usuario no root por seguridad
RUN useradd -m appuser
USER appuser

CMD ["./secure_auth_service"]
