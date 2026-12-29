# syntax=docker/dockerfile:1

ARG GO_VERSION=1.27.5
ARG ALPINE_VERSION=3.25
ARG DISTROLESS_TAG=latest

FROM --platform=$BUILDPLATFORM golang:${GO_VERSION}-alpine${ALPINE_VERSION} AS builder

ENV GOTOOLCHAIN=local

WORKDIR /app

COPY go.mod go.sum ./
RUN go mod download

COPY . .

ARG TARGETOS
ARG TARGETARCH
ARG VERSION=dev
ARG REVISION=
ARG BRANCH=

RUN --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath \
      -ldflags="-s -w \
        -X github.com/prometheus/common/version.Version=${VERSION} \
        -X github.com/prometheus/common/version.Revision=${REVISION} \
        -X github.com/prometheus/common/version.Branch=${BRANCH}" \
      -o /out/domain-registration-exporter ./cmd/domain-registration-exporter

FROM gcr.io/distroless/static-debian13:${DISTROLESS_TAG}

LABEL org.opencontainers.image.source="https://github.com/eldhugr/domain-registration-exporter" \
      org.opencontainers.image.title="domain-registration-exporter" \
      org.opencontainers.image.description="Prometheus exporter for domain registration health, probed over RDAP, WHOIS and DNS" \
      org.opencontainers.image.licenses="Apache-2.0"

COPY --from=builder /out/domain-registration-exporter /usr/local/bin/domain-registration-exporter

USER 65534:65534

EXPOSE 10053

ENTRYPOINT ["/usr/local/bin/domain-registration-exporter"]
