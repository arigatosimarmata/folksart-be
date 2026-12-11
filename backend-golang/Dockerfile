# ==========================================
# Phase 1: High Performance Build Stage
# ==========================================
FROM --platform=${BUILDPLATFORM} golang:1.26-alpine AS builder

WORKDIR /app

# Enable CGO_ENABLED=0 for absolute standalone binary compilation
ENV CGO_ENABLED=0

# Copy dependency markers
COPY go.mod ./
COPY go.sum ./

# Fetch dependencies
RUN go mod download

# Copy source trees
COPY . .

# Compile and optimize binary stripping debug vectors
ARG TARGETOS
ARG TARGETARCH
RUN GOOS=$TARGETOS GOARCH=$TARGETARCH go build -mod=readonly -ldflags="-s -w" -o iam-governance-service .

# ==========================================
# Phase 2: Ultra Minimal Runtime Image
# ==========================================
FROM alpine:3.23

RUN apk --no-cache add ca-certificates tzdata
RUN addgroup -g 10001 -S iam && adduser -u 10001 -S -G iam iam

WORKDIR /app
RUN mkdir -p /app/storage/kyc && chown -R 10001:10001 /app/storage

# Copy output artifact from compiler stage
COPY --from=builder /app/iam-governance-service .
COPY --from=builder /app/migrations ./migrations

# Supply database and Redis settings at runtime. Containers log to stdout.
ENV ENVIRONMENT=production PORT=8080 LOG_TO_FILE=false
USER 10001:10001

EXPOSE 8080

ENTRYPOINT ["./iam-governance-service"]
CMD ["serve"]
