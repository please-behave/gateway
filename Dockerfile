FROM rust:1.100.1-slim-trixie@sha256:391b75c3f92c9be38199a8c5b93a4e05394f1b33e288aac99f327706f918a578 AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
COPY why/contracts/ingest/*.schema.json ./why/contracts/ingest/
RUN cargo build --release --locked && mkdir /buffer

FROM gcr.io/distroless/cc-debian13:nonroot@sha256:147226966a55b5d45e282d5c504872f2b0abcc2ef2a3a7eba44f8e175f872bdd
COPY --from=build /src/target/release/gateway /usr/local/bin/gateway
# A named volume takes over the owner of the directory it is mounted on.
COPY --from=build --chown=65532:65532 /buffer /var/lib/gateway
# The user nonroot of the base image. Kubernetes checks runAsNonRoot only against a number.
USER 65532
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/gateway"]
