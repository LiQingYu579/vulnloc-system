from dataclasses import dataclass, field
from typing import Protocol


class RankerUnavailableError(RuntimeError):
    pass


@dataclass(frozen=True)
class RankerAvailability:
    available: bool
    version: str
    unavailable_reason: str | None = None


@dataclass(frozen=True)
class RankingCandidate:
    function_id: int
    project_id: int
    source_file_id: int
    name: str
    qualified_name: str
    language: str
    file_path: str
    start_line: int
    end_line: int
    line_count: int
    code: str
    signature: str
    code_sha256: str


@dataclass(frozen=True)
class RankingFinding:
    finding_id: int
    rule_id: str
    severity: str
    confidence: str | None
    category: str | None
    message: str
    cwe: str | None
    finding_fingerprint: str


@dataclass(frozen=True)
class RankedFunction:
    function_id: int
    risk_score: float
    static_evidence_score: float
    dangerous_api_score: float
    complexity_score: float
    size_score: float
    finding_count: int
    dangerous_api_count: int
    evidence: dict


@dataclass(frozen=True)
class RankingOutput:
    results: list[RankedFunction]
    warnings: list[str] = field(default_factory=list)


class BaseRanker(Protocol):
    ranker_type: str
    version: str

    def rank(
        self,
        candidates: list[RankingCandidate],
        findings_by_function: dict[int, list[RankingFinding]],
        context: dict | None = None,
    ) -> RankingOutput: ...
