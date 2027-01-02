import networkx as nx
from conftest import ANSWER, FakeLLM

from threatgraph.extraction.extract import extract_report
from threatgraph.graph import build
from threatgraph.ingestion import reports


def links(graph, kind):
    return {(s, t) for s, t, p in graph.edges(data=True) if p["type"] == kind}


def test_report_statements_keep_their_source(graph):
    source, target = "may-2024/ThreatActor/sofacy", "may-2024/Malware/brandnewrat"
    [props] = graph[source][target].values()
    assert props["evidence"] == "In 2016 Sofacy used the BrandNewRAT implant"
    assert props["background"] is True
    assert props["chunk_id"] == "chunk:may-2024:0"
    assert props["report_id"] == "may-2024"
    assert props["model"] and props["extracted_at"]


def test_report_entities_are_linked_to_attack_not_merged(graph):
    assert links(graph, "SAME_AS") == {
        ("may-2024/ThreatActor/sofacy", "G0007"),
        ("may-2024/Malware/zebrocy", "S0251"),
    }
    [(behaviour, technique)] = links(graph, "MAPS_TO")
    assert technique == "T1566.001"
    assert graph.nodes[behaviour]["name"] == "email with malicious attachment"
    assert graph.nodes["ioc:ip:203.0.113.7"]["ioc_type"] == "ip"


def test_rebuild_is_identical_and_survives_saving(project, graph):
    again, _ = project()  # technique choices come from the cache
    assert nx.utils.graphs_equal(graph, again)
    build.save(graph, project.folder / "graph.json")
    assert nx.utils.graphs_equal(graph, build.load(project.folder / "graph.json"))
    build.save_graphml(graph, project.folder / "graph.graphml")
    assert nx.read_graphml(project.folder / "graph.graphml").number_of_nodes() == len(graph)


def test_adding_a_report_keeps_the_rest_and_links_new_names(project, graph):
    second = project.folder / "Second.txt"
    second.write_text(project.source.read_text())
    data = reports.ingest_file(second, project.folder / "chunks", {})
    extract_report(data, project.folder / "extractions", FakeLLM(ANSWER), progress=False)
    bigger, _ = project()
    assert set(graph) < set(bigger)
    # BrandNewRAT is not in ATT&CK, so the two reports are linked to each other.
    assert ("second/Malware/brandnewrat", "may-2024/Malware/brandnewrat") in links(
        bigger, "SAME_AS"
    )


def test_a_changed_report_replaces_its_old_statements(project, graph):
    project.source.write_text("Nothing about any attacker is written in this report any more.")
    assert reports.ingest_file(project.source, project.folder / "chunks", project.metadata)
    changed, _ = project()
    assert "may-2024/ThreatActor/sofacy" not in changed
