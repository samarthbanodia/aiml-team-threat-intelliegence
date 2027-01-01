# Decisions Log

## 2027-01-01 — Project kickoff

- **Decision**: Start as a free/local-first GraphRAG (Ollama preferred).
- **Why**: Multiple team members; avoid API costs and rate limits during indexing.
- **Alternatives considered**: Pure free API (Groq/Gemini) — usable for querying only.

- **Decision**: Use GitHub Issues + this docs folder as shared context for humans and agents.
- **Why**: Agents can read AGENTS.md + open issues + docs to stay aware of others' work.

## Open

- Graph database: Neo4j Community vs FalkorDB vs pure NetworkX + Parquet export.
- Primary local model for extraction (needs good JSON / structured output).
