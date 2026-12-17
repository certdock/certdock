# Build stage: a static binary with no C dependencies. It runs on the
# platform of the builder, and Go compiles for the target platform. Only
# BuildKit sets BUILDPLATFORM, TARGETOS and TARGETARCH. Without them, the
# image is for the platform of the builder.
FROM --platform=${BUILDPLATFORM:-linux} golang:1.27.5 AS build

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download

COPY cmd ./cmd
COPY internal ./internal
ARG TARGETOS TARGETARCH
# The release version, for example v1.2.3. Empty for a development build.
ARG VERSION
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags="-s -w -X main.version=${VERSION}" \
    -o /out/certdock ./cmd/certdock

# Final stage: no shell and no package manager. It runs as root (UID 0)
# because certdock sets the owner of certificate files (step.owner). The
# compose file drops every capability except CHOWN, DAC_OVERRIDE and FOWNER.
FROM gcr.io/distroless/static-debian12

LABEL org.opencontainers.image.title="certdock" \
      org.opencontainers.image.description="Certificates from step-ca for labeled Docker containers" \
      org.opencontainers.image.source="https://github.com/llewis1234/certdock" \
      org.opencontainers.image.licenses="Apache-2.0"

COPY --from=build /out/certdock /usr/local/bin/certdock
ENTRYPOINT ["/usr/local/bin/certdock"]
CMD ["run"]
