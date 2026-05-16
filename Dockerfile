FROM golang:1.22-alpine AS build
WORKDIR /src
COPY go.mod ./
RUN go mod download
COPY . .
RUN go build -trimpath -ldflags="-s -w" -o /out/quackgate ./cmd/quackgate

FROM alpine:3.20
RUN apk add --no-cache ca-certificates \
    && adduser -D -H -u 10001 quackgate \
    && mkdir -p /home/quackgate \
    && chown -R quackgate:quackgate /home/quackgate
USER quackgate
WORKDIR /home/quackgate
COPY --from=build /out/quackgate /usr/local/bin/quackgate
EXPOSE 7494
ENTRYPOINT ["quackgate"]
CMD ["serve", "--config", "/etc/quackgate/quackgate.yaml"]
