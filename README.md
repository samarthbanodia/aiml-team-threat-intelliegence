# AIML Team Threat Intelligence

Collaborative GraphRAG system for cybersecurity threat analysis.

**AIML Team @ IIT Bombay** theme project.

## Goal

Ingest threat reports (and structured sources like MITRE ATT&CK) → build a knowledge graph → when a new threat arrives, answer questions about it by combining graph structure + retrieval (GraphRAG).

This is a lighter, free/local-first evolution of the earlier [AI-For-Security](https://github.com/samarthbanodia/AI-For-Security) project.

## Key Principles

- **Free / local-first**: Prefer Ollama + open models (Qwen, Gemma, gpt-oss, etc.) for indexing. Free APIs (Groq, Gemini, OpenRouter) only for lighter querying or experiments.
- **Collaborative**: Shared schema, prompts, and decisions in the repo so humans and agents stay in sync.
- **Explainable**: Prefer graph paths + citations over pure black-box RAG.

## High-level Architecture

1. **Data sources**
   - MITRE ATT&CK STIX (seed graph)
   - Unstructured threat reports (PDF/TXT)
   - Optional: NVD/CVE, CISA KEV, OTX, abuse.ch feeds

2. **Pipeline**
   - Ingestion & chunking
   - LLM entity/relation extraction
   - Graph construction (Neo4j Community, FalkorDB, or NetworkX + Parquet)
   - Community detection + hierarchical summaries (GraphRAG style)
   - Hybrid retrieval (local subgraph + global community summaries)
   - Question answering with citations

3. **Outputs**
   - Knowledge graph that can answer: "What techniques does this new APT use?", "How does this malware relate to known campaigns?", etc.

## Quick Start (local)

```bash
# Install Ollama and pull models
ollama pull qwen2.5:14b   # or larger / better JSON-capable model
ollama pull nomic-embed-text

# Python env
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

# (Optional) Neo4j via Docker
# docker run -d --name neo4j -p 7474:7474 -p 7687:7687 -e NEO4J_AUTH=neo4j/password neo4j:5
```

See `docs/` for schema, prompts, and decisions.

## Collaboration

- Use **Issues** for tasks (assignees, labels, acceptance criteria).
- **AGENTS.md** is loaded by coding agents for shared context.
- Protect `main`; all changes via PR.
- Decisions and schema live in `docs/` so everyone (and their agents) stay aligned.

## License

MIT (or your preference)
