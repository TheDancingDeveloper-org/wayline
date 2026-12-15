.PHONY: build test lint web-build web-test clean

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

clean:
	rm -rf bin web/dist
