FROM rust:1.98-slim

WORKDIR /app
COPY modsmart-rs /app

RUN cargo build --release --features internals --example kv

ENTRYPOINT ["cargo", "run", "--release", "--features", "internals", "--example", "kv", "--"]
CMD ["arg1", "arg2", "arg3", "arg4"]
