from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
import uuid


@dataclass
class Service:
    port: int
    protocol: str
    state: str
    service: str
    version: str = ""

    def as_dict(self) -> Dict[str, Any]:
        return self.__dict__.copy()

@dataclass
class Endpoint:
    url: str
    scheme: str = ""
    host: str = ""
    port: Optional[int] = None
    source_tool: str = ""
    metadata: Dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> Dict[str, Any]:
        return self.__dict__.copy()


@dataclass
class Observation:
    title: str
    category: str
    target: str
    source_tool: str
    evidence: str = ""
    confidence: float = 0.5
    endpoint: Optional[Endpoint] = None
    metadata: Dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> Dict[str, Any]:
        data = self.__dict__.copy()

        if self.endpoint:
            data["endpoint"] = self.endpoint.as_dict()

        return data


@dataclass
class Finding:
    title: str
    category: str
    severity: str = "info"
    scanner_severity: str = ""
    impact: float = 1.0
    exploitability: float = 1.0
    confidence: float = 0.5
    exposure: float = 1.0
    evidence: str = ""
    source_tool: str = ""
    target: str = ""
    recommendation: str = "Review and validate this finding."
    metadata: Dict[str, Any] = field(default_factory=dict)
    finding_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    score: float = 0.0
    score_breakdown: Dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> Dict[str, Any]:
        return self.__dict__.copy()

@dataclass
class CorrelationGroup:
    target: str
    key: str
    findings: List[Finding] = field(default_factory=list)
    sources: List[str] = field(default_factory=list)
    confidence: float = 0.0

    def as_dict(self) -> Dict[str, Any]:
        return {
            "target": self.target,
            "key": self.key,
            "findings": [f.as_dict() for f in self.findings],
            "sources": self.sources,
            "confidence": self.confidence,
        }
    
@dataclass
class ToolResult:
    tool: str
    category: str
    target: str
    started_at: str
    finished_at: str
    return_code: Optional[int]
    stdout: str = ""
    stderr: str = ""
    duration_seconds: float = 0.0
    status: str = "success"
    command: List[str] = field(default_factory=list)
    services: List[Service] = field(default_factory=list)
    endpoints: List[Endpoint] = field(default_factory=list)
    observations: List[Observation] = field(default_factory=list)
    findings: List[Finding] = field(default_factory=list)
    normalization_complete: bool = False
    # Persist provenance so repeated normalization can refresh only derived findings.
    normalization_generated_ids: Optional[List[str]] = None

    def as_dict(self) -> Dict[str, Any]:
        data = self.__dict__.copy()
        data["services"] = [s.as_dict() for s in self.services]
        data["findings"] = [f.as_dict() for f in self.findings]
        data["endpoints"] = [e.as_dict() for e in self.endpoints]
        data["observations"] = [o.as_dict() for o in self.observations]
        return data


@dataclass
class Session:
    target: str
    profile: str
    started_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    results: List[ToolResult] = field(default_factory=list)
    notes: List[str] = field(default_factory=list)
    session_id: str = field(
        default_factory=lambda: f"{datetime.now():%Y%m%d_%H%M%S}_{uuid.uuid4().hex[:12]}"
    )
    # Derived, serializable attack-surface graph; older sessions default to empty.
    asset_intelligence: Dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> Dict[str, Any]:
        return {
            "session_id": self.session_id,
            "target": self.target,
            "profile": self.profile,
            "started_at": self.started_at,
            "results": [r.as_dict() for r in self.results],
            "notes": self.notes,
            "asset_intelligence": self.asset_intelligence,
        }
