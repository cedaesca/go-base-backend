# Simple Makefile for a Go project

OPENAPI_DIR := docs/openapi
OPENAPI_ROOT_FILE := root.yaml
OPENAPI_BUNDLE_FILE := dist/openapi.yaml
OPENAPI_DOCS_DIR := dist/reference
OPENAPI_DOCS_FILE := dist/reference/index.html
OPENAPI_ROOT := $(OPENAPI_DIR)/$(OPENAPI_ROOT_FILE)
OPENAPI_BUNDLE := $(OPENAPI_DIR)/$(OPENAPI_BUNDLE_FILE)
OPENAPI_DOCS := $(OPENAPI_DIR)/$(OPENAPI_DOCS_DIR)
DOCKER_COMPOSE ?= docker compose
OPENAPI_SERVICE ?= openapi-tooling
OPENAPI_CLI ?= $(DOCKER_COMPOSE) exec $(OPENAPI_SERVICE)

# Build the application
all: build test

build:
	@echo "Building..."
	
	
	@go build -o main.exe cmd/api/main.go

# Run the application
run:
	@go run cmd/api/main.go
# Create DB container
docker-run:
	@docker compose up -d --build

docker-run-dev:
	@$(DOCKER_COMPOSE) --profile dev up -d --build

# Shutdown DB container
docker-down:
	@docker compose down

# Test the application
test:
	@echo "Testing..."
	@go test ./... -v
# Integrations Tests for the application
itest:
	@echo "Running integration tests..."
	@RUN_DATABASE_TESTS=1 go test ./internal/database -v


# Create a new SQL migration using goose
migration:
	@if [ -z "$(name)" ]; then echo "Usage: make migration name=NAME"; exit 1; fi
	@cd migrations && goose create $(name) sql

migration-run:
	@goose up

# Reset and re-run all migrations
migration-refresh:
	@goose reset && goose up

# Clean the binary
clean:
	@echo "Cleaning..."
	@rm -f main

# Ensure the OpenAPI tooling container is running before executing CLI commands
ensure-openapi-service:
	@container_id=$$($(DOCKER_COMPOSE) ps -q $(OPENAPI_SERVICE)); \
	if [ -z "$$container_id" ]; then \
		echo "Error: $(OPENAPI_SERVICE) container is not running. Start it with 'make docker-run-dev'."; \
		exit 1; \
	fi

# Live Reload
watch:
	@powershell -ExecutionPolicy Bypass -Command "if (Get-Command air -ErrorAction SilentlyContinue) { \
		air; \
		Write-Output 'Watching...'; \
	} else { \
		Write-Output 'Installing air...'; \
		go install github.com/air-verse/air@latest; \
		air; \
		Write-Output 'Watching...'; \
	}"

openapi-lint: ensure-openapi-service
	@echo "Linting OpenAPI spec (containerized)..."
	@$(OPENAPI_CLI) redocly lint $(OPENAPI_ROOT_FILE)

openapi-bundle: ensure-openapi-service
	@echo "Bundling OpenAPI spec (containerized)..."
	@mkdir -p $(OPENAPI_DIR)/dist
	@$(OPENAPI_CLI) redocly bundle $(OPENAPI_ROOT_FILE) --output $(OPENAPI_BUNDLE_FILE)
	@echo "Building static reference docs..."
	@mkdir -p $(OPENAPI_DOCS)
	@$(OPENAPI_CLI) redocly build-docs $(OPENAPI_ROOT_FILE) --output $(OPENAPI_DOCS_FILE)
	@echo "Static docs available at $(OPENAPI_DOCS_FILE)"


.PHONY: all build run test clean watch docker-run docker-down itest migration openapi-lint openapi-bundle ensure-openapi-service
