# Entity & Relationship Schema (draft)

## Core Node Types

### From MITRE ATT&CK
- Tactic
- Technique / SubTechnique
- ThreatActor / IntrusionSet
- Malware
- Tool
- Mitigation
- Campaign
- DataSource / DataComponent

### From Threat Reports
- ThreatActor
- Malware
- Tool / Software
- Vulnerability (CVE)
- Campaign / Operation
- IOC (IP, domain, hash, URL)
- Organization / Target
- Report (source document)

## Key Relationships

| Relationship     | From          | To            | Notes                          |
|------------------|---------------|---------------|--------------------------------|
| USES             | ThreatActor   | Technique     |                                |
| USES             | ThreatActor   | Malware       |                                |
| EXPLOITS         | Malware       | Vulnerability |                                |
| ATTRIBUTED_TO    | Campaign      | ThreatActor   |                                |
| MAPS_TO          | ReportEntity  | MITRETechnique| TTP alignment                  |
| SAME_AS          | Entity        | Entity        | Entity resolution              |
| OBSERVED_IN      | Entity        | Report        | Provenance                     |
| TARGETS          | ThreatActor   | Organization  |                                |

## Entity Resolution

Order of matching:
1. Exact ID / name
2. Alias lists
3. Fuzzy string (≥88)
4. Embedding similarity (≥0.85)

Create `SAME_AS` edges. Do not merge nodes until reviewed.

## Open decisions

- Final storage backend
- Whether to include GNN layer later (optional)
- Embedding model choice for local setup
