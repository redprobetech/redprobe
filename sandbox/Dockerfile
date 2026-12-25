# Build from the repo root:  docker build -f sandbox/Dockerfile -t redprobe .
# nuclei v3 requires Go >= 1.26.
FROM golang:1.26-alpine AS builder
RUN apk add --no-cache git gcc musl-dev libpcap-dev

# Install Go security tools
RUN go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest && \
    go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest && \
    go install -v github.com/projectdiscovery/katana/cmd/katana@latest && \
    go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest && \
    go install -v github.com/hahwul/dalfox/v2@latest

WORKDIR /src
COPY . .
RUN CGO_ENABLED=0 go build -o /go/bin/redprobe ./cmd/redprobe

FROM alpine:3.20
RUN apk add --no-cache ca-certificates libpcap bind-tools
COPY --from=builder /go/bin/subfinder /go/bin/httpx /go/bin/katana \
                    /go/bin/nuclei /go/bin/dalfox /go/bin/redprobe /usr/local/bin/

# Create the unprivileged user first so templates land in ITS home (~/nuclei-templates),
# not in root's home where the scanner user could not read them.
RUN adduser -D -u 10001 scanner
USER scanner
RUN nuclei -update-templates -silent || true
ENTRYPOINT ["redprobe"]
