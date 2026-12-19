FROM golang:1.27.5-bookworm AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -o /out/infraguard ./cmd/infraguard

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --create-home --uid 10001 infraguard \
    && install -d -o 10001 -g 10001 -m 0700 /home/infraguard/.config/infraguard
COPY --from=build /out/infraguard /usr/local/bin/infraguard
COPY --chown=10001:10001 --chmod=0600 configs/example.yaml /home/infraguard/.config/infraguard/example.yaml
USER infraguard
WORKDIR /home/infraguard
ENTRYPOINT ["/usr/local/bin/infraguard"]
CMD ["help"]
