FROM golang:1.26-alpine AS builder
WORKDIR /app
RUN apk add --no-cache ca-certificates
COPY go.work go.work.sum ./
COPY platform/go.mod platform/go.sum ./platform/
COPY services/auth/go.mod services/auth/go.sum ./services/auth/
COPY services/projects/go.mod services/projects/go.sum* ./services/projects/
COPY services/control/go.mod services/control/go.sum* ./services/control/
COPY services/gateway/go.mod services/gateway/go.sum* ./services/gateway/
COPY services/migrator/go.mod services/migrator/go.sum* ./services/migrator/
COPY services/risk/go.mod services/risk/go.sum* ./services/risk/
RUN go mod download
COPY platform/ ./platform/
COPY services/auth/ ./services/auth/
COPY services/projects/ ./services/projects/
WORKDIR /app/services/projects
RUN CGO_ENABLED=0 GOOS=linux go build -ldflags="-w -s" -o /bin/projects-server ./cmd/server

FROM alpine:3.19
RUN apk --no-cache add ca-certificates
WORKDIR /app
COPY --from=builder /bin/projects-server /app/projects-server
USER 10001:10001
EXPOSE 8082
ENTRYPOINT ["/app/projects-server"]
