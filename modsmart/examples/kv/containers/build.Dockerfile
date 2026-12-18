FROM rust:1.100-slim

WORKDIR /app
ARG root
COPY $root /app

RUN cargo build --release --features internals --example kv

ENTRYPOINT ["cargo", "run", "--release", "--features", "internals", "--example", "kv", "--"]
CMD ["arg1", "arg2", "arg3", "arg4"]
