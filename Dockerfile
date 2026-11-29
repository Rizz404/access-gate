FROM golang:1.27 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o /access-gate . && mkdir /data

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /access-gate /access-gate
# a named volume mounted here inherits this ownership, so the nonroot user can write the DB
COPY --from=build --chown=65532:65532 /data /data
ENV GATE_DB=/data/access-gate.db
EXPOSE 9180 9181 9182
ENTRYPOINT ["/access-gate"]
