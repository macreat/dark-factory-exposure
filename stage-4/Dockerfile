FROM golang:1.22-alpine AS build
WORKDIR /src
COPY go.mod ./
COPY main.go ./
COPY internal ./internal
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /exposure . && mkdir /data

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /exposure /exposure
COPY --from=build --chown=65532:65532 /data /data
ENV DATA_DIR=/data
EXPOSE 8080
ENTRYPOINT ["/exposure"]
