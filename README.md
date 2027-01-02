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

## How it works

```
MITRE ATT&CK ──────────────────────────────┐
                                           ├─> graph.json ─> find evidence ─> answer with citations
reports ─> chunks ─> LLM extraction ─> checks ┘
```

| Step | Command | Issue |
|---|---|---|
| Turn MITRE ATT&CK into nodes and edges | `threatgraph ingest-mitre` | #3 |
| Read PDF, HTML and TXT reports (with OCR) into chunks | `threatgraph ingest-reports` | #4 |
| Find entities and relationships with a local LLM | `threatgraph extract` | #6 |
| Link names to ATT&CK and build the graph | `threatgraph build-graph` | #7, #8 |
| Answer a question with citations | `threatgraph query "..."` | #9, #10 |
| Do all of this for one new report | `threatgraph add-report file.pdf` | #16 |
| Run the test questions | `threatgraph eval` | #11 |

Three checks keep the answers honest:

1. A statement from the LLM is kept only if its quote is in the report, word for word.
2. The LLM picks an ATT&CK technique from a list. It cannot make up an ID.
3. Citations in an answer are checked in code, and a sentence without one is pointed out.

This is a simple form of GraphRAG: it starts at the entities in the question and walks the graph around them. Community detection and summaries are left for later (see [decisions](docs/decisions.md)).

## Quick start

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
threatgraph ingest-mitre
threatgraph build-graph --no-llm
threatgraph query --show-context "What techniques do APT28 and APT29 have in common?"
```

This shows the evidence without any LLM. For written answers and your own reports, set up Ollama: [docs/setup.md](docs/setup.md).

## Where things are

- `src/threatgraph/`: `ingestion`, `extraction`, `resolution`, `graph`, `retrieval`, `eval`, and `cli.py`
- `prompts/`: every prompt, as a text file
- `data/reports.csv`: our reports with their links. The files themselves are not in git, because the vendors own them.
- `data/output/`: everything the commands write. It is not in git and can always be rebuilt.
- `docs/`: [setup](docs/setup.md), [schema](docs/schema.md), [decisions](docs/decisions.md), [test questions](docs/eval_questions.md)

## Collaboration

- Use **Issues** for tasks (assignees, labels, acceptance criteria).
- **AGENTS.md** is loaded by coding agents for shared context.
- Protect `main`; all changes via PR.
- Decisions and schema live in `docs/` so everyone (and their agents) stay aligned.

## License

MIT (or your preference)
