# The muster command line only: there is no server to run.
FROM golang:1.27.4-alpine AS build
ARG VERSION=v0.1.0
ARG COMMIT=unknown
ARG DATE=unknown
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download && go mod verify
COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=0 go build -trimpath -buildvcs=false \
	-ldflags "-s -w -buildid= -X main.version=$VERSION -X main.commit=$COMMIT -X main.date=$DATE" \
	-o /out/muster ./cmd/muster && mkdir -m 0700 /out/data

FROM scratch
COPY --from=build /out/muster /muster
COPY --from=build --chown=65532:65532 /out/data /data
ENV HOME=/data MUSTER_HOME=/data/muster
WORKDIR /data
USER 65532:65532
ENTRYPOINT ["/muster"]
