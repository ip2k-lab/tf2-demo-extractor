# Build context: the repository root. Pins were resolved against Docker Official Images.
FROM rust:1.100-bookworm@sha256:ee8a3230f0354f37138a93947f3e75893448215e160623e125340aa2da114b1d AS build
RUN apt-get update && apt-get install -y --no-install-recommends libopus-dev=1.3.1-3 && rm -rf /var/lib/apt/lists/*
WORKDIR /build
ENV CARGO_BUILD_JOBS=2
COPY Cargo.toml Cargo.lock ./
COPY condition-policy.json ./condition-policy.json
COPY src ./src
COPY tests ./tests
COPY tools ./tools
# Build the wav feature (libopus); default output stays Ogg/Opus.
RUN cargo test --locked --features wav && cargo build --release --locked --features wav && strip target/release/tf2-extract target/release/tf2-order target/release/tf2-order-batch
# Keep the runtime minimal and use the same libopus build as the linker.
FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e
COPY --from=build /build/target/release/tf2-extract /usr/local/bin/tf2-extract
COPY --from=build /build/target/release/tf2-order /usr/local/bin/tf2-order
COPY --from=build /build/target/release/tf2-order-batch /usr/local/bin/tf2-order-batch
COPY --from=build /usr/lib/x86_64-linux-gnu/libopus.so.0.8.0 /usr/local/lib/libopus.so.0
COPY --from=build /usr/share/doc/libopus0/copyright /usr/share/doc/libopus0/copyright
RUN ldconfig && mkdir /in /out
WORKDIR /in
USER 1000:1000
ENTRYPOINT ["/usr/local/bin/tf2-extract"]
# /out is a bind mount and already exists. The extractor creates a new child.
CMD ["--out", "/out/result", "/in"]
