# RustCrypto's crates from crates.io. Cargo.lock fixes every version and its checksum.
FROM rust:1-bookworm@sha256:7085845219c18e7c5b1f34ed9ce89b84f822f2e3d54a02774cedc996ac0f304f AS build
WORKDIR /src
COPY . .
# extra_ca is only for computers whose antivirus or company proxy signs web traffic again. Without it nothing changes.
RUN --mount=type=secret,id=extra_ca,required=false \
    cat /etc/ssl/certs/ca-certificates.crt $(ls /run/secrets/extra_ca 2>/dev/null) > /tmp/ca.pem \
 && CARGO_HTTP_CAINFO=/tmp/ca.pem cargo fetch --locked && rm /tmp/ca.pem
RUN cargo build --release --locked --offline -j 3 && mkdir /out && cp target/release/reader target/release/repro /out/

FROM debian:trixie-slim@sha256:a72b4433de1cf7d6bae0c4cee74d0547f58601a643b3375f070c51600d63b6b2
COPY --from=build /out/ /usr/local/bin/
USER nobody
EXPOSE 7000
CMD ["reader"]
