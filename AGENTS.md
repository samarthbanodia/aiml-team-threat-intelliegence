# AGENTS.md — Shared context for coding agents

This file is intended to be read by every coding agent (Claude Code, Codex, Cursor, etc.) working in this repository.

## Project purpose

AIML Team (IIT Bombay) collaborative GraphRAG for cybersecurity threat analysis.

Build knowledge graphs from:
- Structured: MITRE ATT&CK STIX
- Unstructured: threat reports (PDF/TXT)

Then answer questions about new threats using graph traversal + retrieval.

## Non-negotiables

- Prefer **local / free** models (Ollama). Do not introduce paid API keys as a hard dependency.
- Keep the **entity schema** and relationship types consistent (see `docs/schema.md`).
- All generated graph artifacts or intermediate JSON should be reproducible from the pipeline.
- Prefer explainable answers with citations / graph paths.

## Current focus / conventions

- Entity types: ThreatActor, Malware, Tool, Technique (MITRE), Vulnerability/CVE, Campaign, IOC, Report.
- Relationship examples: USES, EXPLOITS, ATTRIBUTED_TO, MAPS_TO, SAME_AS, OBSERVED_IN.
- Storage: Start with NetworkX or Neo4j Community. Document choice in `docs/decisions.md`.
- Prompts live in `prompts/`.
- Evaluation questions live in `docs/eval_questions.md`.

## How to stay in sync

1. Read open issues labeled `schema`, `pipeline`, or `decision`.
2. Check latest commits to `docs/` and `prompts/`.
3. When proposing a change to schema or major design, open an issue first.
4. Reference issue numbers in commits and PRs.

## Related prior work

https://github.com/samarthbanodia/AI-For-Security — heavier version with GPT-4o + GNN. This repo is the free/local collaborative version.
