# Build: docker build --build-arg VERSION=v0.1.0 -t gnmi-proxy .
# Run:   docker run --rm -v "$PWD/proxy.yaml:/etc/gnmi-proxy/proxy.yaml:ro" -p 57401:57401 gnmi-proxy
FROM --platform=$BUILDPLATFORM golang:1.27 AS build
ARG TARGETOS TARGETARCH VERSION=dev
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY *.go ./
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags "-s -w -X main.version=$VERSION" -o /out/gnmi-proxy .

# distroless: no shell, runs as uid 65532
FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/gnmi-proxy /usr/local/bin/gnmi-proxy
WORKDIR /etc/gnmi-proxy
ENTRYPOINT ["/usr/local/bin/gnmi-proxy"]
CMD ["-config", "/etc/gnmi-proxy/proxy.yaml"]
