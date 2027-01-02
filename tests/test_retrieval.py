import pytest
from conftest import FakeLLM

from threatgraph.retrieval.answer import NO_ANSWER, answer
from threatgraph.retrieval.context import Context, Evidence, Retriever


@pytest.fixture
def retriever(graph):
    return Retriever(graph)


@pytest.mark.parametrize(
    "question, names",
    [
        ("What does Fancy Bear use?", ["APT28 (G0007)"]),
        ("What does Lazarus use?", ["Lazarus Group (G0032)"]),
        ("How is APT28's T1027 mitigated?", ["APT28 (G0007)", "Obfuscated Files (T1027)"]),
        ("Who used BrandNewRAT?", ["BrandNewRAT (may-2024/Malware/brandnewrat)"]),
        ("Is there anything at work?", []),  # "at" is also a tool
        ("Who is behind Zebrocy?", ["Zebrocy (S0251)"]),
        ("What does APT99 use?", []),
    ],
)
def test_entities_in_a_question(retriever, question, names):
    assert retriever.retrieve(question).entities == names


def test_a_typing_mistake_is_corrected_and_said(retriever):
    context = retriever.retrieve("What is known about Zebrocky?")
    assert context.entities == ["Zebrocy (S0251)"]
    assert "was not found" in context.notes[0]


def test_an_ambiguous_name_is_said(retriever):
    context = retriever.retrieve("What does Shared Name use?")
    assert len(context.entities) == 2
    assert "more than one thing" in context.notes[0]


def test_attack_and_report_facts_are_joined(retriever):
    text = retriever.retrieve("Which groups use phishing?").as_prompt()
    # APT29 comes from ATT&CK. APT28 comes from the report, under another name.
    assert "threat actors that use it: 2 (1 seen in our reports). APT28 (G0007); APT29" in text
    assert "sent emails with a malicious attachment to ministries" in text
    assert "a model matched this to ATT&CK" in text


def test_things_in_common_are_counted(retriever):
    first = retriever.retrieve("Which techniques do APT28 and APT29 share?").evidence[2]
    assert "In common between APT28 and APT29" in first.text
    assert "2. Obfuscated Files (T1027)" in first.text


def test_background_is_marked_and_sources_have_links(retriever):
    context = retriever.retrieve("Who used BrandNewRAT?")
    statement = next(e for e in context.evidence if e.id.startswith("G"))
    assert "background" in statement.text
    assert statement.url == "https://vendor.example/sofacy"


def test_context_stays_within_the_budget(retriever):
    context = retriever.retrieve("What does APT28 use?", max_tokens=150)
    assert 0 < sum(len(e.text) for e in context.evidence) <= 150 * 3.5


def test_without_evidence_the_llm_is_not_asked(retriever):
    llm = FakeLLM()
    assert answer(retriever.retrieve("What does APT99 use?"), llm).text == NO_ANSWER
    assert llm.usage.calls == 0


CONTEXT = Context(
    "q", [], [Evidence("G1", "APT28 uses Phishing (T1566).", "A"), Evidence("S1", "Text.", "B")], []
)


def test_citations_are_checked():
    text = (
        "APT28 uses T1566 [G1]. It also uses T1027 [G1, G9].\n"
        "Here is more:\n- It is a group [S1][G1]\n- It likes cats."
    )
    result = answer(CONTEXT, FakeLLM(text))
    assert [s.id for s in result.sources] == ["G1", "S1"]
    assert "G9" not in result.text
    assert len(result.warnings) == 3
    assert "does not exist: G9" in result.warnings[0]
    assert "does not mention T1027" in result.warnings[1]
    assert result.warnings[2] == "No citation: - It likes cats."


def test_missing_citations_are_asked_for_once_more():
    assert answer(CONTEXT, FakeLLM("It is so.", "It is so [G1].")).warnings == []
    result = answer(CONTEXT, FakeLLM("It is so.", "It is so."))
    assert "cites no evidence" in result.warnings[0]


def test_the_model_can_say_it_does_not_know():
    assert answer(CONTEXT, FakeLLM("NOT_FOUND")).found is False


def test_a_replaced_id_is_explained(retriever):
    text = retriever.retrieve("What happened to T1193?").evidence[0].text
    assert "Spearphishing Attachment (T1566.001)" in text
    assert "replaced Old Attachment (T1193)" in text
