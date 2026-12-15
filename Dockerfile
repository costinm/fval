FROM rust:1-slim-bookworm AS build

RUN apt-get update && apt-get install -y --no-install-recommends \
    musl-tools \
    && rm -rf /var/lib/apt/lists/*
RUN rustup target add x86_64-unknown-linux-musl

WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY include ./include

RUN RUSTFLAGS="-C target-feature=+crt-static" \
    CC_x86_64_unknown_linux_musl=musl-gcc \
    CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=musl-gcc \
    cargo build --locked --release --target x86_64-unknown-linux-musl -p fval-gen --bin fval-gen && \
    RUSTFLAGS="-C target-feature=+crt-static" \
    CC_x86_64_unknown_linux_musl=musl-gcc \
    CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=musl-gcc \
    cargo build --locked --release --target x86_64-unknown-linux-musl -p micro-cel --bin celc --features translate

FROM scratch
COPY --from=build /src/target/x86_64-unknown-linux-musl/release/fval-gen /bin/fval-gen
COPY --from=build /src/target/x86_64-unknown-linux-musl/release/celc /bin/celc
COPY --from=build /src/include/framed.h /include/framed.h
ENV PATH=/bin
ENTRYPOINT ["/bin/fval-gen"]
