import pytest
from conftest import ANSWER, REPORT, FakeLLM
from typer.testing import CliRunner

from threatgraph import cli
from threatgraph.files import write_json

runner = CliRunner()


@pytest.fixture
def folder(tmp_path, monkeypatch, attack):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("DATA_DIR", "out")
    write_json(tmp_path / "out/mitre.json", attack)
    return tmp_path


def run(*arguments):
    return runner.invoke(cli.app, list(arguments))


def test_commands_from_report_to_answer(folder, monkeypatch):
    (folder / "one.txt").write_text(REPORT)
    answers = [ANSWER, {"technique_id": "T1566.001"}, "APT28 sent malicious attachments [G1]."]
    monkeypatch.setattr(cli, "LLM", lambda s: FakeLLM(answers.pop(0), settings=s))
    added = run("add-report", "one.txt")
    assert added.exit_code == 0, added.output
    answered = run("query", "How does APT28 deliver phishing?")
    assert answered.exit_code == 0, answered.output
    assert "Sources\n[G1]" in answered.output
    assert "1 of    1 chunks" in run("stats").output
    write_json(
        folder / "q.json", [{"question": "What does Zebrocy exploit?", "facts": ["CVE-2017-0199"]}]
    )
    assert "1 of 1 questions" in run("eval", "--no-llm", "--questions", "q.json").output


def test_a_missing_step_is_explained(folder):
    result = run("query", "What does APT28 use?")
    assert result.exit_code == 1
    assert "threatgraph build-graph" in result.output


def test_ollama_not_running_is_explained(folder, monkeypatch):
    monkeypatch.setenv("OLLAMA_BASE_URL", "http://127.0.0.1:9/v1")
    result = run("check-llm")
    assert result.exit_code == 1
    assert "ollama serve" in result.output
