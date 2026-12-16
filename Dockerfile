FROM rust:1-slim-bookworm AS build

RUN rustup target add x86_64-unknown-linux-musl

WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY include ./include

RUN set -eu; \
    RUSTFLAGS="-C target-feature=+crt-static" \
    CARGO_PROFILE_RELEASE_DEBUG=0 \
    CARGO_PROFILE_RELEASE_STRIP=symbols \
    cargo build --locked --release --target x86_64-unknown-linux-musl -p fval-gen --bin fval-gen && \
    RUSTFLAGS="-C target-feature=+crt-static" \
    CARGO_PROFILE_RELEASE_DEBUG=0 \
    CARGO_PROFILE_RELEASE_STRIP=symbols \
    cargo build --locked --release --target x86_64-unknown-linux-musl -p micro-cel --bin celc --features translate && \
    for bin in /src/target/x86_64-unknown-linux-musl/release/fval-gen /src/target/x86_64-unknown-linux-musl/release/celc; do \
        [ -x "$bin" ] || { echo "ERROR: missing executable $bin" >&2; exit 1; }; \
        readelf -h "$bin" >/dev/null; \
        if readelf -lW "$bin" | grep -F INTERP >/dev/null; then \
            echo "ERROR: $bin has PT_INTERP (dynamic loader)" >&2; exit 1; \
        fi; \
        if readelf -dW "$bin" | grep -F '(NEEDED)' >/dev/null; then \
            echo "ERROR: $bin has DT_NEEDED dependencies" >&2; exit 1; \
        fi; \
        if readelf -SW "$bin" | grep -E '[[:space:]]\.(symtab|debug_)' >/dev/null; then \
            echo "ERROR: $bin is not stripped" >&2; exit 1; \
        fi; \
    done

FROM scratch
COPY --from=build /src/target/x86_64-unknown-linux-musl/release/fval-gen /bin/fval-gen
COPY --from=build /src/target/x86_64-unknown-linux-musl/release/celc /bin/celc
COPY --from=build /src/include/framed.h /include/framed.h
ENV PATH=/bin
ENTRYPOINT ["/bin/fval-gen"]
