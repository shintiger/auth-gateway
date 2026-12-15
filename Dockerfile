FROM golang:1.22-alpine AS builder
WORKDIR /src
COPY go.mod main.go main_test.go ./
RUN go mod tidy && go test -v ./... && CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/auth-gateway .

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=builder /out/auth-gateway /auth-gateway
EXPOSE 4180
ENTRYPOINT ["/auth-gateway"]
