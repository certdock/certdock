# Build stage: a static binary with no C dependencies.
FROM golang:1.27.4 AS build

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download

COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/certdock ./cmd/certdock

# Final stage: no shell and no package manager. It runs as root (UID 0)
# because certdock sets the owner of certificate files (step.owner). The
# compose file drops every capability except CHOWN, DAC_OVERRIDE and FOWNER.
FROM gcr.io/distroless/static-debian12

LABEL org.opencontainers.image.title="certdock" \
      org.opencontainers.image.description="Certificates from step-ca for labeled Docker containers" \
      org.opencontainers.image.source="https://github.com/llewis1234/certdock"

COPY --from=build /out/certdock /usr/local/bin/certdock
ENTRYPOINT ["/usr/local/bin/certdock"]
CMD ["run"]
