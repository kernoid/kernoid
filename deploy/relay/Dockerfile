# SPDX-License-Identifier: AGPL-3.0-or-later
# The relay by itself, ghcr.io/kernoid/kernoid-relay (docs/relay.md): the program kernoid-relay and nothing else. Built from
# the repository's root: docker build -f deploy/relay/Dockerfile .
FROM docker.io/library/rust:1.99.1-slim-trixie AS build
WORKDIR /src
COPY . .
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked -p kernoid-relay --no-default-features --features program --bin kernoid-relay \
    && cp target/release/kernoid-relay /kernoid-relay
RUN mkdir /data

# distroless publishes no version tags; the digest pins the nonroot image of 2026-10-23 (as ../../Dockerfile).
FROM gcr.io/distroless/cc-debian13:nonroot@sha256:83b9b50586253821cf63ffcec87d3d94265a093ad30da232039af962dd8f4edf
COPY --from=build /kernoid-relay /usr/local/bin/kernoid-relay
# A new volume takes the owner and the rights of the directory it covers.
COPY --from=build --chown=65532:65532 --chmod=700 /data /data
ENV KERNOID_RELAY__DATA=/data KERNOID_RELAY__HTTP__LISTEN=0.0.0.0:8480
VOLUME /data
EXPOSE 8480
ENTRYPOINT ["/usr/local/bin/kernoid-relay"]
CMD ["serve"]
