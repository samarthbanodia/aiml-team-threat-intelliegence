"""A tiny ATT&CK, a tiny report and a stand-in for the LLM, so tests need no Ollama."""

import json

import pytest

from threatgraph.extraction.extract import extract_report
from threatgraph.graph import build
from threatgraph.ingestion import mitre, reports
from threatgraph.llm import LLM, LLMError
from threatgraph.resolution.techniques import TechniqueMapper

REPORT = """Sofacy, also called Fancy Bear, returned in May 2024 with a new campaign.

The group sent emails with a malicious attachment to ministries in Ukraine, and the attachment \
installed the Zebrocy downloader on each computer. Zebrocy exploited CVE-2017-0199 to run its code.

In 2016 Sofacy used the BrandNewRAT implant against other victims. The server was 203[.]0[.]113[.]7.
"""

ANSWER = {
    "entities": [
        {
            "type": "ThreatActor",
            "name": "Sofacy",
            "aliases": ["Fancy Bear", "Invented Alias", "SOFACY", "a new campaign"],
        },
        {"type": "Malware", "name": "Zebrocy"},
        {"type": "Malware", "name": "BrandNewRAT"},
        {"type": "Malware", "name": "NotInTheText"},
        {"type": "Vulnerability", "name": "cve-2017-0199"},
    ],
    "behaviours": [
        {
            "who": "Sofacy",
            "behaviour": "email with malicious attachment",
            "evidence": "The group sent emails with a malicious attachment to ministries",
        },
    ],
    "relationships": [
        {
            "source": "Zebrocy",
            "target": "CVE-2017-0199",
            "type": "EXPLOITS",
            "evidence": "Zebrocy exploited CVE-2017-0199 to run its code.",
        },
        {
            "source": "Sofacy",
            "target": "BrandNewRAT",
            "type": "USES",
            "evidence": "In 2016 Sofacy used the BrandNewRAT implant",
            "background": True,
        },
        {  # reworded evidence
            "source": "Sofacy",
            "target": "Zebrocy",
            "type": "USES",
            "evidence": "Sofacy deployed Zebrocy on many machines.",
        },
        {  # a vulnerability cannot use anything
            "source": "CVE-2017-0199",
            "target": "Zebrocy",
            "type": "USES",
            "evidence": "Zebrocy exploited CVE-2017-0199 to run its code.",
        },
    ],
}


class FakeLLM(LLM):
    """Gives prepared answers in order, through the real parsing and repair code."""

    def __init__(self, *answers, settings=None):
        from threatgraph.config import Settings

        super().__init__(settings or Settings(_env_file=None))
        self.answers = [a if isinstance(a, str) else json.dumps(a) for a in answers]
        self.prompts = []

    def _complete(self, messages, max_tokens, **extra):
        self.prompts.append(messages[-1]["content"])
        self.usage.calls += 1
        if not self.answers:
            raise LLMError("Cannot reach Ollama")
        return self.answers.pop(0), False


def obj(kind, attack_id, name, **extra):
    return {
        "type": kind,
        "id": f"{kind}--{attack_id}",
        "name": name,
        "external_references": [
            {
                "source_name": "mitre-attack",
                "external_id": attack_id,
                "url": f"https://attack.example/{attack_id}",
            }
        ],
        **extra,
    }


def rel(source, kind, target, **extra):
    return {
        "type": "relationship",
        "id": f"relationship--{source}-{kind}-{target}",
        "source_ref": source,
        "relationship_type": kind,
        "target_ref": target,
        **extra,
    }


def phase(name):
    return {"kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": name}]}


@pytest.fixture
def bundle():
    group, technique, malware = "intrusion-set--", "attack-pattern--", "malware--"
    component = "x-mitre-data-component--DC0001"
    return {
        "objects": [
            {"type": "x-mitre-collection", "id": "c", "x_mitre_version": "1.0"},
            obj("x-mitre-tactic", "TA0001", "Initial Access", x_mitre_shortname="initial-access"),
            obj("attack-pattern", "T1566", "Phishing", **phase("initial-access")),
            obj(
                "attack-pattern",
                "T1566.001",
                "Spearphishing Attachment",
                description="Adversaries may send emails with a malicious attachment.",
                x_mitre_is_subtechnique=True,
                **phase("initial-access"),
            ),
            obj("attack-pattern", "T1193", "Old Attachment", revoked=True, **phase("gone")),
            obj("attack-pattern", "T1027", "Obfuscated Files", description="Encrypt a payload."),
            obj("course-of-action", "T1193", "Old mitigation", x_mitre_deprecated=True),
            obj("course-of-action", "M1017", "User Training"),
            obj("intrusion-set", "G0007", "APT28", aliases=["APT28", "Fancy Bear", "Sofacy"]),
            obj("intrusion-set", "G0016", "APT29", aliases=["APT29", "Shared Name"]),
            obj("intrusion-set", "G0032", "Lazarus Group", aliases=["Shared Name"]),
            obj("malware", "S0251", "Zebrocy", x_mitre_aliases=["Zebrocy", "Zekapab"]),
            obj("tool", "S0110", "at"),
            obj("x-mitre-data-component", "DC0001", "Email Content"),
            {
                "type": "x-mitre-analytic",
                "id": "analytic",
                "x_mitre_log_source_references": [{"x_mitre_data_component_ref": component}],
            },
            {
                "type": "x-mitre-detection-strategy",
                "id": "strategy",
                "x_mitre_analytic_refs": ["analytic"],
            },
            rel("strategy", "detects", technique + "T1566"),
            rel(technique + "T1193", "revoked-by", technique + "T1566.001"),
            rel(technique + "T1566.001", "subtechnique-of", technique + "T1566"),
            rel("course-of-action--M1017", "mitigates", technique + "T1566"),
            rel(
                group + "G0007",
                "uses",
                malware + "S0251",
                description="[APT28](https://x) has used Zebrocy.(Citation: Vendor 2020)",
                external_references=[{"source_name": "Vendor 2020", "url": "https://v.example"}],
            ),
            rel(group + "G0016", "uses", technique + "T1566.001"),
            rel(group + "G0007", "uses", technique + "T1027"),
            rel(group + "G0016", "uses", technique + "T1027"),
            rel(group + "G0016", "uses", technique + "T1193"),
        ]
    }


@pytest.fixture
def attack(bundle):
    return mitre.parse(bundle)


@pytest.fixture
def project(tmp_path, attack):
    """A report that was read and extracted, and a function that builds the graph from it."""
    source = tmp_path / "May 2024.txt"
    source.write_text(REPORT)
    described = {
        source.name: {
            "url": "https://vendor.example/sofacy",
            "title": "Sofacy returns",
            "publisher": "Vendor",
            "published": "2024-05-20",
        }
    }
    data = reports.ingest_file(source, tmp_path / "chunks", described)
    extract_report(data, tmp_path / "extractions", FakeLLM(ANSWER), progress=False)

    def make(llm=None):
        mapper = TechniqueMapper(attack, tmp_path / "mappings.json", llm)
        found = reports.load_chunk_files(tmp_path / "chunks")
        return build.build(attack, found, tmp_path / "extractions", mapper)

    make.folder, make.data, make.metadata, make.source = tmp_path, data, described, source
    return make


@pytest.fixture
def graph(project):
    return project(FakeLLM({"technique_id": "T1566.001"}))[0]
