# Go's standard library. Nothing is downloaded.
FROM golang:1.27-trixie@sha256:9e90ede802d84ae4c908cea5ebd9751386bd5c925d94e51c45b38844341e4e50 AS build
WORKDIR /src
COPY . .
RUN CGO_ENABLED=0 GOFLAGS=-p=2 go build -trimpath -ldflags="-s -w" -o /out/reader . \
 && CGO_ENABLED=0 GOFLAGS=-p=2 go build -trimpath -ldflags="-s -w" -o /out/repro ./repro

FROM debian:trixie-slim@sha256:a72b4433de1cf7d6bae0c4cee74d0547f58601a643b3375f070c51600d63b6b2
COPY --from=build /out/ /usr/local/bin/
USER nobody
EXPOSE 7000
CMD ["reader"]
