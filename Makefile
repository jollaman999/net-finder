BINARY    := net-finder
GO        := CGO_ENABLED=0 go
GOFLAGS   :=
PREFIX    := /usr/local/bin
IMAGE     := jollaman999/net-finder

VERSION   := $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS   := -s -w -X main.version=$(VERSION)

.PHONY: all build agents clean install uninstall run dev deps fmt vet \
        update release docker-build docker-push docker-run docker-up docker-down

all: build

# AGENT_DIR is where agents puts nf-agent, the collector net-finder runs on
# Linux SSH targets, for internal/agentbin to embed into net-finder. A
# net-finder built without running agents first holds no collector.
AGENT_DIR    := internal/agentbin/bin
AGENT_ARCHES := amd64 arm64 arm

build: agents
	$(GO) build $(GOFLAGS) -ldflags '$(LDFLAGS)' -o $(BINARY) ./cmd/net-finder

# agents builds nf-agent static for each of AGENT_ARCHES (arm is ARMv7).
# The Dockerfile does the same.
agents:
	@for a in $(AGENT_ARCHES); do \
		echo "GOOS=linux GOARCH=$$a go build -o $(AGENT_DIR)/nf-agent-linux-$$a ./cmd/nf-agent"; \
		GOOS=linux GOARCH=$$a GOARM=7 $(GO) build $(GOFLAGS) -trimpath -ldflags '-s -w' -o $(AGENT_DIR)/nf-agent-linux-$$a ./cmd/nf-agent || exit 1; \
	done

clean:
	rm -f $(BINARY) $(BINARY)-linux-* SHA256SUMS SHA256SUMS.sig $(AGENT_DIR)/nf-agent-linux-*

# RELEASE_PLATFORMS is what a release is built for. net-finder runs on Linux
# only. Each entry becomes net-finder-<os>-<arch>, the name the update on the
# Settings page downloads (internal/install, assetName). Each holds nf-agent
# for all of AGENT_ARCHES, whatever its own platform.
RELEASE_PLATFORMS := linux/amd64 linux/arm64

# RELEASE_SIGNING_KEY is the private half of the release key, the PKCS#8 PEM
# file `openssl genpkey -algorithm ed25519` writes. It is read by
# tools/releasesign and nothing else, and never copied into the tree.
RELEASE_SIGNING_KEY ?= $(HOME)/net-finder/nf.key

# release builds the binaries for RELEASE_PLATFORMS with CGO off, writes
# SHA256SUMS and signs it into SHA256SUMS.sig. The four files go up on the
# GitHub release.
#
# The version is the vX.Y.Z tag on HEAD, built into the binaries with
# -X main.version and named on the first line of SHA256SUMS,
# "# net-finder vX.Y.Z", which the signature covers. An update refuses a
# release whose tag is not the version that line names, so the release has
# to go up under that tag. Tag the commit first; a working tree with changes
# is refused, since the binaries would claim a version they were not built
# from. tools/releasesign refuses a key that is not the one the program
# checks against, and SHA256SUMS is taken away again when signing fails: a
# release with checksums and no signature is one no update takes.
release: clean
	@if [ ! -f "$(RELEASE_SIGNING_KEY)" ]; then \
		echo "no signing key at $(RELEASE_SIGNING_KEY): a release is not made unsigned; set RELEASE_SIGNING_KEY to where the key is" >&2; \
		exit 1; \
	fi; \
	tags=$$(git tag --list 'v*' --points-at HEAD | grep -E '^v[0-9]+\.[0-9]+\.[0-9]+$$'); \
	if [ -z "$$tags" ]; then \
		echo "HEAD has no vX.Y.Z tag: tag the commit the release is made from first" >&2; \
		exit 1; \
	fi; \
	if [ $$(printf '%s\n' "$$tags" | wc -l) -ne 1 ]; then \
		echo "HEAD has more than one vX.Y.Z tag:" $$tags >&2; \
		exit 1; \
	fi; \
	if [ -n "$$(git status --porcelain --untracked-files=no)" ]; then \
		echo "the working tree has changes: the binaries would say $$tags and not be $$tags" >&2; \
		exit 1; \
	fi; \
	tag=$$tags; \
	echo "signing the release as $$tag"; \
	$(MAKE) --no-print-directory agents || exit 1; \
	files=; \
	for p in $(RELEASE_PLATFORMS); do \
		os=$${p%%/*}; arch=$${p##*/}; \
		out=$(BINARY)-$$os-$$arch; \
		echo "GOOS=$$os GOARCH=$$arch go build -o $$out"; \
		GOFLAGS= GOOS=$$os GOARCH=$$arch CGO_ENABLED=0 go build -ldflags "-s -w -X main.version=$$tag" -o $$out ./cmd/net-finder || exit 1; \
		if go version -m $$out | grep -q -- '-tags=.*dev'; then echo "$$out is a development build (-tags dev): it would install updates unsigned" >&2; exit 1; fi; \
		files="$$files $$out"; \
	done; \
	{ printf '# net-finder %s\n' "$$tag" && sha256sum $$files; } > SHA256SUMS || exit 1; \
	echo "wrote SHA256SUMS"; \
	go run ./tools/releasesign "$(RELEASE_SIGNING_KEY)" SHA256SUMS "$$tag" || { rm -f SHA256SUMS; exit 1; }

install: build
	sudo install -m 755 $(BINARY) $(PREFIX)/$(BINARY)

uninstall:
	sudo rm -f $(PREFIX)/$(BINARY)

run: build
	sudo ./$(BINARY)

dev:
	@which air > /dev/null 2>&1 || go install github.com/air-verse/air@latest
	air

deps:
	$(GO) mod download
	$(GO) mod tidy

# update moves every module to its latest version, except modernc.org/libc:
# modernc.org/sqlite asks for exactly the libc version its own go.mod names.
update:
	go get -u ./...
	v=$$(go list -m -f '{{.Version}}' modernc.org/sqlite); \
	libc=$$(go mod graph | sed -n "s|^modernc.org/sqlite@$$v modernc.org/libc@||p"); \
	test -n "$$libc" && go mod edit -require=modernc.org/libc@$$libc
	go mod tidy

fmt:
	$(GO) fmt ./...

vet:
	$(GO) vet ./...

docker-build:
	docker build --build-arg VERSION=$(VERSION) -t $(IMAGE):$(VERSION) -t $(IMAGE):latest .

docker-push: docker-build
	docker push $(IMAGE):$(VERSION)
	docker push $(IMAGE):latest

docker-run:
	docker run --rm --network host --cap-add NET_RAW --cap-add NET_ADMIN \
		-v "$(CURDIR)/config:/root/.config/net-finder" -v /etc/machine-id:/etc/machine-id:ro \
		$(IMAGE):latest

docker-up:
	VERSION=$(VERSION) docker compose up -d --build

docker-down:
	docker compose down
