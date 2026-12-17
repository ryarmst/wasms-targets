FROM golang:1.23-alpine AS build
WORKDIR /src
COPY go.mod ./
COPY *.go ./
RUN CGO_ENABLED=0 go build -o /ledgerline .

FROM alpine:3.20
COPY --from=build /ledgerline /ledgerline
EXPOSE 8080
CMD ["/ledgerline"]
