# The example CAWG CA: the web front end and the Rust server in one image.
#
#   docker build -t ca-example-cawg --build-context owt=../Open_Wallet_Tauri .
#   docker run -p 8080:8080 -v ca-data:/data ca-example-cawg
#
# Configure with the env vars in the README (PUBLIC_ORIGIN, CA_CERT/CA_KEY,
# RESEND_API_KEY, EMAIL_FROM). State and the CA's keys live in /data: mount a
# volume there or they are lost when the container goes.

FROM node:22-bookworm-slim AS web
WORKDIR /web
COPY web/package.json web/package-lock.json ./
RUN npm ci
COPY web/ ./
RUN npm run build

FROM rust:1-bookworm AS server
# The DIDComm framework, at ../Open_Wallet_Tauri as Cargo.toml has it
COPY --from=owt Cargo.toml /Open_Wallet_Tauri/
COPY --from=owt crates/owt-didcomm /Open_Wallet_Tauri/crates/owt-didcomm
COPY --from=owt crates/owt-agent /Open_Wallet_Tauri/crates/owt-agent
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release --locked --bin ca-example-cawg --bin enroll-wallet

FROM debian:bookworm-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --home-dir /data ca \
    && mkdir /data && chown ca /data
COPY --from=server /src/target/release/ca-example-cawg /src/target/release/enroll-wallet /usr/local/bin/
COPY --from=web /web/dist /app/web/dist
ENV PORT=8080 DATA_DIR=/data WEB_DIST=/app/web/dist
USER ca
VOLUME /data
EXPOSE 8080
CMD ["ca-example-cawg"]
