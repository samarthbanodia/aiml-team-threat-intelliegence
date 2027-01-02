-include .env
LLM_MODEL ?= qwen3.5:9b
EMBED_MODEL ?= nomic-embed-text

.PHONY: models check test lint

models:
	ollama pull $(LLM_MODEL)
	ollama pull $(EMBED_MODEL)

check:
	threatgraph check-llm

test:
	pytest -q

lint:
	ruff check . && ruff format --check .
