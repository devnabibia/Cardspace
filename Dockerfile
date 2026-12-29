FROM rust:1.91-slim-bookworm AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock schema.sql ./
COPY src ./src
COPY web ./web
RUN cargo build --release --locked

FROM debian:bookworm-slim
COPY --from=build /src/target/release/cardspace /src/target/release/migrate-legacy /usr/local/bin/
USER 10001:10001
EXPOSE 8080
CMD ["cardspace"]
