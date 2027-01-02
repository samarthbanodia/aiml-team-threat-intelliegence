import pytest

from threatgraph.ingestion import mitre


def edges(data, kind):
    return [(e["source_id"], e["target_id"]) for e in data["edges"] if e["type"] == kind]


def test_parse_keeps_sources_and_skips_dead_links(attack):
    nodes = {n["id"]: n for n in attack["nodes"]}
    assert nodes["T1193"]["status"] == "revoked"
    assert nodes["T1193"]["type"] == "Technique"  # not the old mitigation with the same ID
    assert nodes["G0007"]["aliases"] == ["Fancy Bear", "Sofacy"]
    assert nodes["T1566.001"]["full_name"] == "Phishing: Spearphishing Attachment"
    assert ("G0016", "T1193") not in edges(attack, "USES")
    assert edges(attack, "REVOKED_BY") == [("T1193", "T1566.001")]
    assert edges(attack, "DETECTS") == [("DC0001", "T1566")]
    uses = next(e for e in attack["edges"] if e["target_id"] == "S0251")
    assert uses["evidence"] == "APT28 has used Zebrocy."
    assert uses["references"] == [{"name": "Vendor 2020", "url": "https://v.example"}]


def test_parse_refuses_duplicate_ids(bundle):
    bundle["objects"].append(bundle["objects"][2] | {"id": "attack-pattern--other"})
    with pytest.raises(ValueError, match="T1566 appears twice"):
        mitre.parse(bundle)


def test_download_refuses_a_changed_file(tmp_path):
    (tmp_path / f"enterprise-attack-{mitre.VERSION}.json").write_text("{}")
    with pytest.raises(ValueError, match="does not match"):
        mitre.download(tmp_path)
