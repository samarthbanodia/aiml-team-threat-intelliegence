"""The entity and relationship vocabulary. docs/schema.md explains it."""

from enum import StrEnum
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class NodeType(StrEnum):
    # MITRE ATT&CK only
    TACTIC = "Tactic"
    MITIGATION = "Mitigation"
    DATA_COMPONENT = "DataComponent"
    # MITRE ATT&CK and reports
    TECHNIQUE = "Technique"
    THREAT_ACTOR = "ThreatActor"
    MALWARE = "Malware"
    TOOL = "Tool"
    CAMPAIGN = "Campaign"
    # Reports only
    VULNERABILITY = "Vulnerability"
    IOC = "IOC"
    ORGANIZATION = "Organization"
    REPORT = "Report"
    CHUNK = "Chunk"


class RelationType(StrEnum):
    USES = "USES"
    EXPLOITS = "EXPLOITS"
    ATTRIBUTED_TO = "ATTRIBUTED_TO"
    TARGETS = "TARGETS"
    # Added by code, never by the LLM
    OBSERVED_IN = "OBSERVED_IN"
    PART_OF = "PART_OF"
    SAME_AS = "SAME_AS"
    MAPS_TO = "MAPS_TO"
    # MITRE ATT&CK only
    SUBTECHNIQUE_OF = "SUBTECHNIQUE_OF"
    IN_TACTIC = "IN_TACTIC"
    MITIGATES = "MITIGATES"
    DETECTS = "DETECTS"
    REVOKED_BY = "REVOKED_BY"


N = NodeType
_SOFTWARE = {N.MALWARE, N.TOOL}
_ACTING = {N.THREAT_ACTOR, N.CAMPAIGN, *_SOFTWARE}

# Which relationships the LLM may report, and between which types.
EXTRACTABLE: dict[RelationType, tuple[set[NodeType], set[NodeType]]] = {
    RelationType.USES: (_ACTING, {N.TECHNIQUE, *_SOFTWARE}),
    RelationType.EXPLOITS: (_ACTING, {N.VULNERABILITY}),
    RelationType.ATTRIBUTED_TO: ({N.CAMPAIGN, *_SOFTWARE}, {N.THREAT_ACTOR}),
    RelationType.TARGETS: (_ACTING, {N.ORGANIZATION}),
}


class Entity(BaseModel):
    """One thing the LLM found in a chunk."""

    model_config = ConfigDict(extra="ignore")

    type: Literal["ThreatActor", "Malware", "Tool", "Vulnerability", "Campaign", "Organization"]
    name: str = Field(min_length=1)
    aliases: list[str] = []


class Behaviour(BaseModel):
    """Something an attacker or malware does. It becomes a Technique node and a USES edge."""

    model_config = ConfigDict(extra="ignore")

    who: str
    behaviour: str = Field(min_length=3)
    evidence: str
    background: bool = False


class Relationship(BaseModel):
    """One statement the LLM found in a chunk."""

    model_config = ConfigDict(extra="ignore")

    source: str
    target: str
    type: Literal["USES", "EXPLOITS", "ATTRIBUTED_TO", "TARGETS"]
    evidence: str = Field(description="Copied exactly from the text")
    background: bool = Field(
        default=False, description="True for history or other incidents, not this report's subject"
    )


class Extraction(BaseModel):
    model_config = ConfigDict(extra="ignore")

    entities: list[Entity]
    behaviours: list[Behaviour]
    relationships: list[Relationship]
