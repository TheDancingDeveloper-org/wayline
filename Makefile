.PHONY: build test lint web-build web-test clean docker-server docker-agent

# `make web-build && make build` embeds the UI: web-build writes the Vite
# output to internal/web/dist, which wayline-server embeds with go:embed.
build:
	go build -o bin/ ./cmd/...

test:
	go test -race ./...

lint:
	golangci-lint run

web-build:
	cd web && pnpm install --frozen-lockfile && pnpm build

web-test:
	cd web && pnpm install --frozen-lockfile && pnpm typecheck && pnpm test

# Multi-arch images (amd64 + arm64); add --push and a registry tag to publish.
docker-server:
	docker buildx build --platform linux/amd64,linux/arm64 --target server -t wayline-server:dev .

docker-agent:
	docker buildx build --platform linux/amd64,linux/arm64 --target agent -t wayline-agent:dev .

# Generated UI output is removed; the committed .gitkeep stays.
clean:
	rm -rf bin web/dist
	find internal/web/dist -mindepth 1 ! -name .gitkeep -delete
