.PHONY: all build test lint backend agent web up down integration rule-e2e

all: build

build: backend agent

backend:
	cd backend && CGO_ENABLED=0 go build -trimpath -o ../bin/hostguard-api ./cmd/api && CGO_ENABLED=0 go build -trimpath -o ../bin/hostguard-worker ./cmd/worker

agent:
	cd agent && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o ../bin/hostguard-agent-amd64 ./cmd/hostguard-agent
	cd agent && CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -o ../bin/hostguard-agent-arm64 ./cmd/hostguard-agent

web:
	cd web && npm ci && npm run build

test:
	cd backend && go test ./...
	cd agent && go test ./...

lint:
	cd backend && go vet ./...
	cd agent && go vet ./...

up:
	docker compose up -d --build

down:
	docker compose down

integration:
	python3 test/integration/api_flow.py

rule-e2e:
	sudo python3 deploy/scripts/rule_e2e.py
