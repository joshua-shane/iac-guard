# Awk-but-valid Dockerfile: line continuations, escaped quotes, a build stage
# alias, and JSON-form CMD.
# iac-guard:ignore DF-012 kept here to also exercise the own-line directive parser
FROM golang:1.22.2-alpine AS builder
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build \
    -ldflags "-s -w" \
    -o /out/app .

FROM alpine:3.19.1@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb AS runtime
COPY --from=builder /out/app /usr/local/bin/app
ENV APP_MSG="a \"quoted\" value with spaces" \
    GOMAXPROCS=2
RUN adduser -D -u 10001 appuser && \
    mkdir -p /data && chown appuser /data
USER appuser
ENTRYPOINT ["/usr/local/bin/app"]
CMD ["--config", "/etc/app.yaml"]
