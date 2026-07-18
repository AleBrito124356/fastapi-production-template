.DEFAULT_GOAL := help
.PHONY: help install dev fmt lint typecheck test cov run migrate revision up down clean

help: ## Show this help
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) \
		| awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-14s\033[0m %s\n", $$1, $$2}'

install: ## Install runtime + dev dependencies
	pip install -r requirements.txt -r requirements-dev.txt

dev: ## Run the API with autoreload
	uvicorn app.main:app --reload --host 0.0.0.0 --port 8000

run: ## Run the API without reload (4 workers)
	uvicorn app.main:app --host 0.0.0.0 --port 8000 --workers 4

fmt: ## Auto-format and fix imports with ruff
	ruff format app tests
	ruff check --fix app tests

lint: ## Lint with ruff (no fixes)
	ruff check app tests
	ruff format --check app tests

typecheck: ## Static type check with mypy
	mypy app

test: ## Run the test suite (SQLite + fakeredis, no services needed)
	pytest

cov: ## Run tests with a coverage report
	coverage run -m pytest
	coverage report

migrate: ## Apply all migrations
	alembic upgrade head

revision: ## Autogenerate a migration: make revision m="add widgets table"
	alembic revision --autogenerate -m "$(m)"

up: ## Start the full stack (api + postgres + redis)
	docker compose up --build

down: ## Stop the stack and remove volumes
	docker compose down -v

clean: ## Remove caches and build artifacts
	rm -rf .pytest_cache .mypy_cache .ruff_cache .coverage htmlcov *.egg-info
	find . -type d -name __pycache__ -prune -exec rm -rf {} +
