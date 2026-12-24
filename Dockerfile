# The kamukkam command, in a small Linux image.
FROM rust:1-trixie AS build
WORKDIR /src
COPY . .
RUN cargo build --release --locked -p kamukkam-cli

FROM debian:trixie-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*
COPY --from=build /src/target/release/kamukkam /usr/local/bin/kamukkam
ENTRYPOINT ["kamukkam"]
