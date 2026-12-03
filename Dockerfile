# syntax=docker/dockerfile:1
FROM --platform=$BUILDPLATFORM golang:alpine AS builder
WORKDIR /src
COPY . .
ARG TARGETOS
ARG TARGETARCH
RUN CGO_ENABLED=0 GOOS="$TARGETOS" GOARCH="$TARGETARCH" go build -trimpath -o /out/yggtail ./cmd/yggtail

FROM alpine
RUN apk add --no-cache nftables && addgroup -S yggtail
COPY --from=builder /out/yggtail /usr/bin/yggtail
VOLUME ["/etc/yggtail", "/var/lib/yggtail"]
ENTRYPOINT ["/usr/bin/yggtail"]
CMD ["run"]
