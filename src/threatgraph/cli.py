"""The `threatgraph` command."""

import json
import logging
from pathlib import Path

import typer
from tqdm import tqdm

from .config import Settings
from .files import read_json, write_json
from .llm import LLM, LLMError

app = typer.Typer(no_args_is_help=True, pretty_exceptions_enable=False)

METADATA = Path("data/reports.csv")
QUESTIONS = Path("data/eval_questions.json")


@app.callback()
def main(verbose: bool = typer.Option(False, "--verbose", "-v", help="Show debug messages.")):
    """Build a threat intelligence graph from MITRE ATT&CK and reports, and ask it questions."""
    logging.basicConfig(format="%(levelname)s %(name)s: %(message)s")
    logging.getLogger("threatgraph").setLevel(logging.DEBUG if verbose else logging.INFO)


def _stop(message: str) -> typer.Exit:
    typer.secho(message, fg="red", err=True)
    return typer.Exit(1)


def _settings(model: str | None = None) -> Settings:
    return Settings(llm_model=model) if model else Settings()


def _need(path: Path, command: str) -> Path:
    if not path.exists():
        raise _stop(f"{path} is missing. Run `threatgraph {command}` first.")
    return path


def _summary(counts: dict) -> str:
    return ", ".join(f"{k}: {v:,}" for k, v in counts.items()) or "nothing to do"


@app.command()
def check_llm(model: str = typer.Option(None, help="Test this model instead of LLM_MODEL.")):
    """Check that Ollama runs, has the models, returns valid JSON and reads long prompts."""
    from . import prompts
    from .extraction.extract import verify
    from .schema import Extraction

    settings = _settings(model)
    llm = LLM(settings)
    text = (
        "In March 2024, APT28 sent spearphishing emails with a malicious attachment to government "
        "agencies in Ukraine. The attachment installed the HeadLace backdoor, which exploited "
        "CVE-2023-38831 in WinRAR. The attackers then used Mimikatz to steal credentials."
    )
    try:
        installed = {name.removesuffix(":latest") for name in llm.models()}
        for name in (settings.llm_model, settings.embed_model):
            state = "installed" if name.removesuffix(":latest") in installed else "MISSING"
            typer.echo(
                f"{name}: {state}" + (f" (ollama pull {name})" if state != "installed" else "")
            )
        prompt = prompts.fill(prompts.load("extraction"), title="Test", section="-", text=text)
        result = llm.structured(prompt, Extraction)
        entities, relationships, dropped = verify(result, {"text": text, "start": 0})
        for entity in entities:
            typer.echo(f"  {entity['type']}: {entity['name']}")
        for r in relationships:
            typer.echo(f"  {r['source'][1]} {r['type']} {r['target'][1]}")
        typer.echo(f"Statements rejected by the checks: {dropped.total()}")
        cut = llm.context_is_cut(settings.context_tokens + 1000)
    except LLMError as error:
        raise _stop(str(error)) from error
    if cut:
        raise _stop(
            "Ollama cuts long prompts, so answers would miss evidence. Restart it with "
            "OLLAMA_CONTEXT_LENGTH=8192 (see docs/setup.md)."
        )
    typer.secho("Everything works.", fg="green")


@app.command()
def ingest_mitre():
    """Download MITRE ATT&CK and turn it into nodes and edges."""
    from .ingestion import mitre

    settings = _settings()
    data = mitre.ingest(settings.data_dir / "attack", settings.mitre_path)
    typer.echo(
        f"ATT&CK {data['version']}: {len(data['nodes']):,} nodes and {len(data['edges']):,} edges "
        f"in {settings.mitre_path}"
    )


@app.command()
def ingest_reports(
    source: Path = typer.Argument(Path("data/reports"), help="A folder, or one report."),
    metadata: Path = typer.Option(METADATA, help="CSV with file,url,title,publisher,published."),
    chunk_size: int = typer.Option(2000, help="Longest chunk, in characters."),
    overlap: int = typer.Option(0, help="Characters that each chunk repeats from the last one."),
):
    """Read PDF, HTML and TXT reports and split them into chunks."""
    from .ingestion import reports

    settings = _settings()
    try:
        described = reports.read_metadata(metadata)
        done = reports.ingest(source, settings.chunks_dir, described, chunk_size, overlap)
    except (OSError, ValueError) as error:
        raise _stop(str(error)) from error
    typer.echo(_summary({k: len(v) for k, v in done.items()}))
    if done["failed"]:
        raise _stop(f"Could not read: {', '.join(done['failed'])}")


def _load_reports(settings: Settings, only: list[str] | None = None) -> list[dict]:
    from .ingestion.reports import load_chunk_files

    found = load_chunk_files(settings.chunks_dir)
    if not found:
        raise _stop("No reports yet. Run `threatgraph ingest-reports` first.")
    if only:
        found = [
            d for d in found if any(o in (d["report"]["id"], d["report"]["file"]) for o in only)
        ]
        if not found:
            raise _stop(f"No such report: {', '.join(only)}. `threatgraph stats` lists them.")
    return found


@app.command()
def extract(
    report: list[str] = typer.Option(None, help="Only this report (ID or file). Can repeat."),
    limit: int = typer.Option(None, help="Only the first N chunks of each report."),
    model: str = typer.Option(None, help="Use this model instead of LLM_MODEL."),
):
    """Ask the local LLM for entities and relationships. Safe to stop and run again."""
    from .extraction.extract import extract_report

    settings = _settings(model)
    llm = LLM(settings)
    for data in _load_reports(settings, report):
        try:
            totals = extract_report(data, settings.extractions_dir, llm, limit)
        except LLMError as error:
            raise _stop(str(error)) from error
        typer.echo(_summary(totals))
    usage = llm.usage
    typer.echo(f"{usage.calls} calls, {usage.prompt_tokens:,}+{usage.completion_tokens:,} tokens")


@app.command()
def build_graph(
    llm: bool = typer.Option(True, help="Ask the LLM to map behaviour to ATT&CK techniques."),
    embeddings: bool = typer.Option(False, help="Also use EMBED_MODEL to find candidates."),
    graphml: Path = typer.Option(None, help="Also write a GraphML file, for Gephi."),
    model: str = typer.Option(None, help="Use this model instead of LLM_MODEL."),
):
    """Join ATT&CK and everything extracted into one graph."""
    from .graph import build
    from .resolution.techniques import TechniqueMapper

    settings = _settings(model)
    mitre = read_json(_need(settings.mitre_path, "ingest-mitre"))
    try:
        mapper = TechniqueMapper(
            mitre, settings.mappings_path, LLM(settings) if llm else None, embeddings
        )
        graph, counts = build.build(
            mitre,
            _load_reports(settings) if settings.chunks_dir.exists() else [],
            settings.extractions_dir,
            mapper,
            lambda items: tqdm(items, desc="Mapping techniques", disable=not items),
        )
    except LLMError as error:
        raise _stop(str(error)) from error
    build.save(graph, settings.graph_path)
    if graphml:
        build.save_graphml(graph, graphml)
    typer.echo(f"Links: {_summary(counts)}")
    typer.echo(
        f"{graph.number_of_nodes():,} nodes and {graph.number_of_edges():,} edges "
        f"in {settings.graph_path}"
    )


@app.command()
def add_report(
    file: Path = typer.Argument(..., help="A PDF, HTML or TXT report."),
    metadata: Path = typer.Option(METADATA, help="CSV with file,url,title,publisher,published."),
    model: str = typer.Option(None, help="Use this model instead of LLM_MODEL."),
):
    """Read, extract and add one report. The reports already in the graph are not read again."""
    from .ingestion.reports import report_id

    ingest_reports(file, metadata, chunk_size=2000, overlap=0)
    extract([report_id(file)], limit=None, model=model)
    build_graph(llm=True, embeddings=False, graphml=None, model=model)


def _retriever(settings: Settings):
    from .graph import build
    from .retrieval.context import Retriever

    return Retriever(build.load(_need(settings.graph_path, "build-graph")))


@app.command()
def query(
    question: str,
    hops: int = typer.Option(None, min=1, max=2, help="How far to walk from the named entities."),
    show_context: bool = typer.Option(False, help="Print the evidence, and do not ask the LLM."),
    as_json: bool = typer.Option(False, "--json", help="Print JSON."),
    model: str = typer.Option(None, help="Use this model instead of LLM_MODEL."),
):
    """Answer a question with citations."""
    from dataclasses import asdict

    from .retrieval.answer import answer

    settings = _settings(model)
    context = _retriever(settings).retrieve(
        question, hops or settings.k_hops, settings.context_tokens
    )
    if show_context:
        if as_json:
            typer.echo(json.dumps(context.as_dict(), ensure_ascii=False, indent=1))
        else:
            typer.echo(f"Entities: {', '.join(context.entities) or 'none'}")
            typer.echo("\n".join([*context.notes, "", context.as_prompt()]))
        return
    try:
        reply = answer(context, LLM(settings))
    except LLMError as error:
        raise _stop(str(error)) from error
    if as_json:
        typer.echo(
            json.dumps(asdict(reply) | {"notes": context.notes}, ensure_ascii=False, indent=1)
        )
        return
    typer.echo(reply.text)
    if reply.sources:
        typer.secho("\nSources", bold=True)
    for source in reply.sources:
        page = f", page {source.page}" if source.page else ""
        typer.echo(f"[{source.id}] {source.title}{page} {source.url or ''}".rstrip())
        if source.quote:
            typer.echo(f'     "{source.quote[:300]}"')
    for note in context.notes:
        typer.secho(f"Note: {note}", fg="yellow")
    for warning in reply.warnings:
        typer.secho(f"Check: {warning}", fg="yellow")


@app.command("eval")
def evaluate(
    questions: Path = typer.Option(QUESTIONS, help="The test questions."),
    llm: bool = typer.Option(True, help="Also write and check answers, not only retrieval."),
    model: str = typer.Option(None, help="Use this model instead of LLM_MODEL."),
):
    """Ask the test questions and check for the expected facts."""
    from .eval.run import run

    settings = _settings(model)
    try:
        results = run(
            questions,
            _retriever(settings),
            LLM(settings) if llm else None,
            settings.k_hops,
            settings.context_tokens,
            typer.echo,
        )
    except LLMError as error:
        raise _stop(str(error)) from error
    output = settings.data_dir / "eval.json"
    write_json(output, {"model": settings.llm_model if llm else None, "results": results})
    good = sum(r["retrieval_ok"] for r in results)
    typer.echo(f"\nRetrieval found the facts for {good} of {len(results)} questions.")
    if llm:
        good = sum(r["answer_ok"] for r in results)
        typer.echo(f"Answers were right for {good} of {len(results)}. Details: {output}")


@app.command()
def stats():
    """Show what has been read, extracted and linked."""
    from collections import Counter

    from .extraction.extract import current_results

    settings = _settings()
    reports = _load_reports(settings)
    done = [(d, current_results(d, settings.extractions_dir)) for d in reports]
    for data, results in done:
        typer.echo(f"{len(results):4} of {len(data['chunks']):4} chunks  {data['report']['id']}")
    total = sum(len(d["chunks"]) for d in reports)
    typer.echo(
        f"{len(reports)} reports, {sum(len(r) for _, r in done):,} of {total:,} chunks extracted"
    )
    if settings.graph_path.exists():
        from .graph import build

        graph = build.load(settings.graph_path)
        nodes = Counter((p["origin"], p["type"]) for _, p in graph.nodes(data=True))
        edges = Counter((p["origin"], p["type"]) for *_, p in graph.edges(data=True))
        for title, counts in (("Nodes", nodes), ("Edges", edges)):
            typer.echo(title)
            for (source, kind), count in sorted(counts.items()):
                typer.echo(f"  {source:10} {kind:16} {count:>7,}")


@app.command()
def export_neo4j():
    """Copy the graph into Neo4j. Needs the neo4j extra, see docs/setup.md."""
    from .graph import build, neo4j_export

    settings = _settings()
    graph = build.load(_need(settings.graph_path, "build-graph"))
    nodes, edges = neo4j_export.export(graph, settings)
    typer.echo(f"Wrote {nodes:,} nodes and {edges:,} relationships to {settings.neo4j_uri}")


if __name__ == "__main__":
    app()
