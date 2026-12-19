FROM golang:1.26-bookworm AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY *.go index.html ./
RUN go test ./... && CGO_ENABLED=1 go build -trimpath -o /pilot . && mkdir -p /state && touch /state/.keep

FROM debian:bookworm-slim
LABEL org.opencontainers.image.source="https://github.com/Gitarist2018/ProxyPilot"
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
WORKDIR /app
COPY --from=build /pilot /app/pilot
COPY --from=build --chown=10001:10001 /state/ /app/data/
USER 10001:10001
EXPOSE 8080 3128
ENTRYPOINT ["/app/pilot"]
