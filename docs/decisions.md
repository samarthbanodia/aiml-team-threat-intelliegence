# Decisions Log

## 2027-01-01 ""” Project kickoff

- **Decision**: Start as a free/local-first GraphRAG (Ollama preferred).
- **Why**: Multiple team members; avoid API costs and rate limits during indexing.
- **Alternatives considered**: Pure free API (Groq/Gemini) ""” usable for querying only.

- **Decision**: Use GitHub Issues + this docs folder as shared context for humans and agents.
- **Why**: Agents can read AGENTS.md + open issues + docs to stay aware of others' work.

## 2027-01-02: First working pipeline

- **Decision**: The LLM is always an open source model in Ollama.
- **Why**: Free, and nothing leaves our computers.

- **Decision**: NetworkX, saved as one JSON file, is the main store. Neo4j is an optional export.
- **Why**: The graph has about 8,500 nodes and 32,000 edges and loads in about a second, so a database would only add setup for everyone. Neo4j is still good for looking at the graph.
- **Alternatives considered**: Neo4j as the main store, FalkorDB.

- **Decision**: The graph is rebuilt from the saved extractions every time.
- **Why**: It takes seconds, and no old or duplicate data can stay behind. Only the LLM steps are slow, and their results are saved for each chunk.

- **Decision**: Our own ATT&CK parser, pinned to version 20.2, and not `mitreattack-python`.
- **Why**: We need about 150 lines, and results stay the same until we choose to update.

- **Decision**: PDFium, Trafilatura and Tesseract read the reports, and not `pdfminer.six`.
- **Why**: PDFium is much faster. Most of our reports are web pages, and some PDF pages are scans.

- **Decision**: Passages are found with keyword search (BM25), together with the graph.
- **Why**: Questions here contain exact names and IDs, which keyword search handles well. Embedding search for passages can be added and compared later.

- **Deferred**: community detection with hierarchical summaries, and GNNs.
- **Why**: Summaries need many LLM calls, and they answer broad questions ("what are the main themes?") that we do not have yet.

## Open

- Which model everyone uses for extraction.
- Who reviews uncertain name links (see `docs/schema.md`).
