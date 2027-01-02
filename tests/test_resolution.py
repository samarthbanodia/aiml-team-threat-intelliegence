import pytest
from conftest import FakeLLM

from threatgraph.resolution.names import NameResolver
from threatgraph.resolution.techniques import TechniqueMapper


@pytest.mark.parametrize(
    "kind, name, target, method",
    [
        ("ThreatActor", "APT 28", "G0007", "exact"),
        ("ThreatActor", "FANCY-BEAR", "G0007", "alias"),
        ("ThreatActor", "Lazarus", "G0032", "alias"),
        ("ThreatActor", "Lazarus APT group", "G0032", "alias"),
        ("Tool", "Zekapab", "S0251", "alias"),  # reports mix up tools and malware
        ("Malware", "Zebrocyy", "S0251", "fuzzy"),
    ],
)
def test_names_are_linked(attack, kind, name, target, method):
    [link] = NameResolver(attack).resolve(kind, name)
    assert (link.target, link.method, link.needs_review) == (target, method, method == "fuzzy")


@pytest.mark.parametrize("name", ["APT27", "APT280", "Unknown Group"])
def test_different_numbers_and_unknown_names_are_not_linked(attack, name):
    assert NameResolver(attack).resolve("ThreatActor", name) == []


def test_a_shared_alias_is_left_for_a_person(attack):
    links = NameResolver(attack).resolve("ThreatActor", "Shared Name")
    assert {link.target for link in links} == {"G0016", "G0032"}
    assert all(link.needs_review for link in links)


def test_an_alias_from_the_report_is_used(attack):
    [link] = NameResolver(attack).resolve("ThreatActor", "BlueThing", ["Sofacy"])
    assert (link.target, link.method) == ("G0007", "report_alias")


def test_technique_ids_and_names_need_no_llm(attack, tmp_path):
    mapper = TechniqueMapper(attack, tmp_path / "cache.json")
    assert mapper.resolve("phishing", "x").target == "T1566"
    assert mapper.resolve("sent mail", "They used T1193.").target == "T1566.001"  # revoked ID
    assert mapper.resolve("sent a malicious attachment", "x") is None


def test_the_llm_can_only_pick_a_candidate_or_none(attack, tmp_path):
    cache = tmp_path / "cache.json"
    llm = FakeLLM(
        {"technique_id": "T9999"}, {"technique_id": "none"}, {"technique_id": "T1566.001"}
    )
    mapper = TechniqueMapper(attack, cache, llm)
    assert mapper.resolve("malicious attachment one", "x") is None
    assert mapper.resolve("malicious attachment two", "x") is None
    assert mapper.resolve("malicious attachment three", "x").target == "T1566.001"
    mapper.save()
    again = TechniqueMapper(attack, cache)  # no LLM: answers come from the cache
    assert again.resolve("malicious attachment three", "x").method == "llm"
    assert again.resolve("malicious attachment one", "x") is None
