# Multi-stage Dockerfile for Control Service in Go Multi-Module Workspace

# Stage 1: Build binary
FROM golang:1.26-alpine AS builder

WORKDIR /app

RUN apk add --no-cache git ca-certificates tzdata
RUN addgroup -S appgroup && adduser -S appuser -G appgroup

# Copy Go workspace definitions and all workspace module manifests for layer caching
COPY go.work go.work.sum ./
COPY platform/go.mod platform/go.sum* ./platform/
COPY services/auth/go.mod services/auth/go.sum* ./services/auth/
COPY services/control/go.mod services/control/go.sum* ./services/control/
COPY services/gateway/go.mod services/gateway/go.sum* ./services/gateway/
COPY services/migrator/go.mod services/migrator/go.sum* ./services/migrator/
COPY services/projects/go.mod services/projects/go.sum* ./services/projects/
COPY services/risk/go.mod services/risk/go.sum* ./services/risk/

RUN go mod download

# Copy required workspace source (includes embedded SQL migrations in services/control/internal/repository/postgres/migration)
COPY platform/ ./platform/
COPY services/control/ ./services/control/

WORKDIR /app/services/control
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build \
    -ldflags="-w -s -extldflags '-static'" \
    -o /bin/control-server ./cmd/server

# Stage 2: Minimal hardened runtime image
FROM alpine:3.19

RUN apk --no-cache add ca-certificates tzdata

WORKDIR /app

COPY --from=builder /etc/passwd /etc/passwd
COPY --from=builder /etc/group /etc/group
COPY --from=builder /bin/control-server /app/control-server

USER appuser:appgroup

EXPOSE 8083

HEALTHCHECK --interval=10s --timeout=3s --start-period=5s --retries=3 \
  CMD ["/app/control-server", "-healthcheck"]

ENTRYPOINT ["/app/control-server"]
