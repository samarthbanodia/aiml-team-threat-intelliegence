import json

import pytest
from conftest import ANSWER, FakeLLM

from threatgraph.extraction.extract import current_results, extract_report, read_results, verify
from threatgraph.llm import LLMError
from threatgraph.schema import Extraction


def test_only_supported_statements_are_kept(project):
    [(_, result)] = current_results(project.data, project.folder / "extractions")
    names = {e["name"] for e in result["entities"]}
    assert "NotInTheText" not in names
    assert "CVE-2017-0199" in names
    sofacy = next(e for e in result["entities"] if e["name"] == "Sofacy")
    assert sofacy["aliases"] == ["Fancy Bear"]
    assert [r["type"] for r in result["relationships"]] == ["USES", "EXPLOITS", "USES"]
    assert result["dropped"] == {
        "name not in text": 1,
        "evidence not in text": 1,
        "pair not allowed": 1,
    }


def test_evidence_is_the_report_text_not_the_models_copy():
    extraction = Extraction.model_validate(
        {
            "entities": [{"type": "ThreatActor", "name": "A1"}, {"type": "Malware", "name": "B2"}],
            "behaviours": [],
            "relationships": [
                {"source": "a1", "target": "b2", "type": "USES", "evidence": 'A1 used "B2"'}
            ],
        }
    )
    chunk = {"text": "x A1 used\n  \u201cB2\u201d.", "start": 100}
    _, [relation], _ = verify(extraction, chunk)
    assert relation["evidence"] == "A1 used \u201cB2\u201d"
    assert relation["start"] == 102


def test_finished_chunks_are_not_sent_again(project):
    llm = FakeLLM()  # any call would fail
    totals = extract_report(project.data, project.folder / "extractions", llm, progress=False)
    assert totals == {"already done": 1}


def test_another_model_runs_again_and_a_cut_line_is_survived(project):
    path = project.folder / "extractions" / "may-2024.jsonl"
    path.write_text(path.read_text() + '{"chunk_id": "may-20')
    llm = FakeLLM(ANSWER)
    llm.model = "other"
    totals = extract_report(project.data, path.parent, llm, progress=False)
    assert totals["extracted"] == 1
    assert [r["model"] for r in read_results(path).values()] == ["other"]


def test_invalid_json_is_repaired():
    llm = FakeLLM("sorry", "```json\n" + json.dumps(ANSWER) + "\n```")
    assert len(llm.structured("prompt", Extraction).entities) == 5
    assert "not valid" in llm.prompts[1]


def test_a_failed_chunk_is_recorded_and_tried_again(project):
    llm = FakeLLM("no", "no", "no", ANSWER)
    llm.model = "other"
    folder = project.folder / "extractions"
    assert extract_report(project.data, folder, llm, progress=False)["failed"] == 1
    assert current_results(project.data, folder) == []
    assert extract_report(project.data, folder, llm, progress=False)["extracted"] == 1


def test_a_stopped_server_ends_the_run(project):
    llm = FakeLLM()
    llm.model = "other"
    with pytest.raises(LLMError, match="Cannot reach"):
        extract_report(project.data, project.folder / "extractions", llm, progress=False)


def test_a_name_from_the_title_is_allowed_but_marked():
    behaviour = {"behaviour": "screenshot capture", "evidence": "It takes a screenshot"}
    extraction = Extraction.model_validate(
        {
            "entities": [{"type": "Malware", "name": n} for n in ("FogDoor", "Unused", "Other")],
            "behaviours": [behaviour | {"who": "FogDoor"}, behaviour | {"who": "Other"}],
            "relationships": [],
        }
    )
    chunk = {"text": "It takes a screenshot every minute.", "start": 0}
    entities, [relation], dropped = verify(extraction, chunk, "FogDoor and Unused")
    assert relation["implied"] is True
    assert [e["name"] for e in entities] == ["FogDoor", "screenshot capture"]
    assert dropped == {"name not in text": 1, "pair not allowed": 1}


def test_a_reversed_attribution_is_turned_round():
    extraction = Extraction.model_validate(
        {
            "entities": [{"type": "ThreatActor", "name": "A1"}, {"type": "Malware", "name": "B2"}],
            "behaviours": [],
            "relationships": [
                {"source": "A1", "target": "B2", "type": "ATTRIBUTED_TO", "evidence": "B2 is by A1"}
            ],
        }
    )
    _, [relation], _ = verify(extraction, {"text": "B2 is by A1.", "start": 0})
    assert (relation["source"], relation["target"]) == (["Malware", "B2"], ["ThreatActor", "A1"])
