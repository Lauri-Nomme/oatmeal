# syntax=docker/dockerfile:1

FROM rust:1.98-bookworm AS builder
ARG OATMEAL_VERSION=""
ENV OATMEAL_VERSION=${OATMEAL_VERSION}
WORKDIR /src
COPY . .
RUN cargo build --release --locked -p oatmeal

FROM debian:bookworm-slim AS runtime
RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        bubblewrap \
        ca-certificates \
        qemu-user \
        util-linux \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system --gid 10001 oatmeal \
    && useradd --system --uid 10001 --gid 10001 --home-dir /var/lib/oatmeal --shell /usr/sbin/nologin oatmeal \
    && mkdir -p /var/lib/oatmeal/cas /var/lib/oatmeal/staging /var/lib/oatmeal/work /etc/oatmeal/runtimes \
    && chown -R 10001:10001 /var/lib/oatmeal /etc/oatmeal

COPY --from=builder /src/target/release/oatmeal /usr/local/bin/oatmeal

USER 10001:10001
EXPOSE 8795
ENTRYPOINT ["/usr/local/bin/oatmeal"]
CMD ["serve"]
