# Entity and relationship schema

The code for this page is [`src/threatgraph/schema.py`](../src/threatgraph/schema.py). Propose changes in an issue first (#5), then change both together.

## Nodes

| Type | From ATT&CK | From reports | ID |
|---|---|---|---|
| ThreatActor | yes (groups) | yes | `G0007`, or `report-id/ThreatActor/name` |
| Malware, Tool | yes (software) | yes | `S0154`, or `report-id/Malware/name` |
| Campaign | yes | yes | `C0024`, or `report-id/Campaign/name` |
| Technique | yes | yes, as behaviour in the report's words | `T1566.001`, or `report-id/Technique/words` |
| Tactic, Mitigation, DataComponent | yes | no | `TA0001`, `M1017`, `DC0032` |
| Vulnerability | no | yes | `CVE-2017-0199` |
| IOC (`ioc_type`: ip, domain, url, hash) | no | yes | `ioc:ip:203.0.113.7` |
| Organization (a victim, sector or country) | no | yes | `report-id/Organization/name` |
| Report, Chunk | no | yes | `report:report-id`, `chunk:report-id:3` |

- Sub-techniques are `Technique` nodes with `is_subtechnique: true` and a `SUBTECHNIQUE_OF` edge.
- ATT&CK has retired its data sources, so there is no `DataSource` node. Data components took their place.
- A name from a report is a node **of that report**. It is linked to ATT&CK and never merged, so a wrong link can be removed without losing anything. CVEs and IOCs are shared, because the value itself is the identity.
- Every node has `origin`: `mitre` or `report`.

## Relationships

| Type | From | To | Made by |
|---|---|---|---|
| USES | ThreatActor, Campaign, Malware, Tool | Technique, Malware, Tool | ATT&CK, LLM |
| ATTRIBUTED_TO | Campaign, Malware, Tool | ThreatActor | ATT&CK, LLM |
| EXPLOITS | ThreatActor, Campaign, Malware, Tool | Vulnerability | LLM |
| TARGETS | ThreatActor, Campaign, Malware, Tool | Organization | LLM |
| SAME_AS | a report's entity | the ATT&CK entry, or the same name in another report | name matching |
| MAPS_TO | a report's Technique | an ATT&CK Technique | ID, name, or LLM choice |
| OBSERVED_IN | any entity from a report | Chunk | code |
| PART_OF | Chunk | Report | code |
| SUBTECHNIQUE_OF, IN_TACTIC, MITIGATES, DETECTS, REVOKED_BY | | | ATT&CK |

Every relationship that the LLM found has:

- `evidence`: a quote that the code found, word for word, in the chunk
- `chunk_id`, `report_id`, `page`
- `background`: true when the sentence is about the past or another incident
- `implied`: true when the name is only in the report's title, because the passage says "the malware" or "the group"
- `model`, `extracted_at`

### Examples

```
(Sofacy) -USES-> (email with malicious attachment)   evidence: "The group sent emails with a malicious attachment"
(Zebrocy) -EXPLOITS-> (CVE-2017-0199)
(Sofacy) -SAME_AS-> (G0007 APT28)                    method: alias, confidence: 0.95
(email with malicious attachment) -MAPS_TO-> (T1566.001 Spearphishing Attachment)
```

Rejected: `(CVE-2017-0199) -USES-> (Zebrocy)` because a vulnerability cannot use anything, and any statement whose quote is not in the text.

## Entity resolution

The first rule that matches wins. Names are compared without case, spaces or punctuation.

| Method | Example | Confidence | Used in answers |
|---|---|---|---|
| exact | `APT 28` = APT28 | 1.0 | yes |
| alias | `Fancy Bear` = APT28 | 0.95 | yes |
| report_alias: the report itself gives another known name | `BlueThing, also known as Sofacy` | 0.9 | yes |
| ambiguous_*: the name belongs to several entries | | 0.5 | no, `needs_review` |
| fuzzy, 88% alike or more, with the same numbers | `Zebrocyy` | the similarity | no, `needs_review` |
| same_name: two reports share a name that ATT&CK does not have | | 0.9 | yes |

The confidence is a fixed score for each method. It is not a measured probability.

The draft also had embedding similarity (0.85 or more). It is left out for names, because made-up names such as Zebrocy have no meaning that an embedding could compare. Embeddings can help to find technique candidates instead: `threatgraph build-graph --embeddings`.

Techniques work differently. An ATT&CK ID or exact name in the text is used directly. Otherwise, search picks 12 candidates from ATT&CK's descriptions and its example sentences, and the LLM chooses one or none. For 600 example sentences from software and groups that were held back, the right technique was among the 12 candidates 91% of the time (71% with descriptions alone).

The LLM's choice is the weak part. On one report with `qwen3.5:4b`, a quick look at the 70 choices found many good ones, but also clear mistakes, and it almost never said "none". Answers mark these matches, and a larger model should do better.

## Open questions

- Who reviews the links marked `needs_review`, and how do we record the decision?
- Should IOCs be linked to malware, or only to the passage they were found in (as now)?
