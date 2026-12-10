# Multi-stage Dockerfile for Centralized Database Migrator in Go Multi-Module Workspace

FROM golang:1.26-alpine AS builder

WORKDIR /app

RUN apk add --no-cache git ca-certificates tzdata
RUN addgroup -S appgroup && adduser -S appuser -G appgroup

COPY go.work go.work.sum ./
COPY platform/go.mod platform/go.sum* ./platform/
COPY services/auth/go.mod services/auth/go.sum* ./services/auth/
COPY services/control/go.mod services/control/go.sum* ./services/control/
COPY services/gateway/go.mod services/gateway/go.sum* ./services/gateway/
COPY services/migrator/go.mod services/migrator/go.sum* ./services/migrator/
COPY services/projects/go.mod services/projects/go.sum* ./services/projects/
COPY services/risk/go.mod services/risk/go.sum* ./services/risk/

RUN go mod download

COPY platform/ ./platform/
COPY services/auth/ ./services/auth/
COPY services/control/ ./services/control/
COPY services/risk/ ./services/risk/
COPY services/migrator/ ./services/migrator/

WORKDIR /app/services/migrator
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build \
    -ldflags="-w -s -extldflags '-static'" \
    -o /bin/db-migrator ./cmd/migrate

FROM alpine:3.19

RUN apk --no-cache add ca-certificates tzdata

WORKDIR /app

COPY --from=builder /etc/passwd /etc/passwd
COPY --from=builder /etc/group /etc/group
COPY --from=builder /bin/db-migrator /app/db-migrator

USER appuser:appgroup

ENTRYPOINT ["/app/db-migrator"]
