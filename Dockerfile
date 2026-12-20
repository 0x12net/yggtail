# syntax=docker/dockerfile:1
# The Go release is the one of go.mod (scripts/lint.py checks it).
FROM --platform=$BUILDPLATFORM golang:1.27-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS builder
WORKDIR /src
COPY . .
ARG TARGETOS
ARG TARGETARCH
# The build context has no .git: the version comes from the caller
# (sh contrib/semver/version.sh --bare).
ARG VERSION=unknown
RUN CGO_ENABLED=0 GOOS="$TARGETOS" GOARCH="$TARGETARCH" go build -trimpath -ldflags "-X github.com/yggdrasil-network/yggdrasil-go/src/version.buildName=yggtail -X github.com/yggdrasil-network/yggdrasil-go/src/version.buildVersion=$VERSION" -o /out/yggtail ./cmd/yggtail

FROM alpine:3@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e
RUN apk add --no-cache nftables && addgroup -S yggtail
COPY --from=builder /out/yggtail /usr/bin/yggtail
COPY --from=builder /src/LICENSE /src/NOTICE /usr/share/licenses/yggtail/
COPY --from=builder /src/src/ironwood/LICENSE /usr/share/licenses/yggtail/LICENSE.ironwood
VOLUME ["/etc/yggtail", "/var/lib/yggtail"]
ENTRYPOINT ["/usr/bin/yggtail"]
CMD ["run"]
