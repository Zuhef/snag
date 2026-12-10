ARG GO_IMAGE=golang:1.27.5-bookworm@sha256:d4287285014a0f2664e06158c254c19ac707abbdc2120e66cf6a5b6b6d29ed8f
ARG BASE_IMAGE=gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab

FROM ${GO_IMAGE} AS build
WORKDIR /src
ENV CGO_ENABLED=0 GOTOOLCHAIN=local GOFLAGS=-trimpath
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=dev
RUN go build -ldflags "-s -w -X main.version=${VERSION}" -o /out/snag ./cmd/snag \
 && mkdir -p /out/state && chmod 0700 /out/state

FROM ${BASE_IMAGE}
COPY --from=build /out/snag /usr/local/bin/snag
COPY --from=build --chown=65532:65532 --chmod=0700 /out/state /var/lib/snag
COPY docker/snag.yaml /etc/snag/snag.yaml
ENV XDG_STATE_HOME=/var/lib/snag SNAG_PRINT_TOKEN=0
USER 65532:65532
HEALTHCHECK --interval=10s --timeout=3s --start-period=5s --retries=3 CMD ["/usr/local/bin/snag", "health"]
ENTRYPOINT ["/usr/local/bin/snag"]
CMD ["up", "-c", "/etc/snag/snag.yaml", "--no-ui"]
