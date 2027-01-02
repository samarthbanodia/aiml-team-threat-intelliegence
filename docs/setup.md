# Setup

You need Python 3.11 or newer, [Ollama](https://ollama.com/download), and about 10 GB of free disk space. Nothing here needs an API key or a paid service.

## 1. Install

```bash
git clone https://github.com/samarthbanodia/aiml-team-threat-intelliegence.git
cd aiml-team-threat-intelliegence
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements.txt
cp .env.example .env
```

Scanned PDF pages are read with Tesseract. Install it with `brew install tesseract` or `sudo apt install tesseract-ocr`.

## 2. Start Ollama with a longer context

Without a large GPU, Ollama reads only about 4,000 tokens by default and drops the rest of a longer prompt **without an error**. Our answer prompts are longer than that.

- Ollama app: Settings, then set the context length to 8k or more.
- Command line: `OLLAMA_CONTEXT_LENGTH=8192 ollama serve`

## 3. Download the models

```bash
make models      # or: ollama pull qwen3.5:9b && ollama pull nomic-embed-text
make check       # or: threatgraph check-llm
```

`check-llm` extracts from a short test paragraph, and tells you if a model is missing or if Ollama cuts long prompts.

Pick the model for your memory and set `LLM_MODEL` in `.env`:

| Free memory (GPU, or shared memory on a Mac) | Model | Download |
|---|---|---|
| 4 to 6 GB, or no GPU | `qwen3.5:4b` | 3.4 GB |
| 8 GB (the default) | `qwen3.5:9b` | 6.6 GB |
| 16 GB | `gpt-oss:20b` | 13 GB |
| 24 GB | `qwen3.5:27b` | 17 GB |

Only `qwen3.5:4b` has been tested with this project so far. Everybody can use a different model for questions. For extraction, agree on one model, so that the graph is consistent.

## 4. Add reports

Put PDF, HTML or TXT files in `data/reports/`. They are ignored by git, because the vendors own them. `data/reports.csv` lists our 126 reports with their links, and gives the titles and links that answers cite. Add a line there for a new report.

## 5. Build the graph and ask

```bash
threatgraph ingest-mitre
threatgraph ingest-reports
threatgraph extract --report unit42-stately-taurus-activity-in-southeast-asia-links-to-bookworm
threatgraph build-graph
threatgraph query "What malware is linked to Stately Taurus?"
```

Start with a few reports. Extraction reads one chunk at a time: on a 4-core machine without a GPU, `qwen3.5:4b` took about 90 seconds for each, so 20 minutes for one report. A GPU or a recent Mac should be much faster, but we have not measured one yet. All 126 reports have 3,120 chunks. You can stop `extract` at any time and run it again, because finished chunks are skipped.

Questions about MITRE ATT&CK work without any extraction. Questions about a report that was not extracted yet still work through text search.

## Neo4j (optional)

Nothing needs Neo4j. It is useful for looking at the graph and for writing Cypher.

```bash
docker compose up -d
pip install -e ".[neo4j]"
NEO4J_PASSWORD=threatgraph threatgraph export-neo4j
```

Then open http://localhost:7474 and log in as `neo4j` with the password `threatgraph`.
