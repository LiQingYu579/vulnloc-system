import re
from collections import Counter

from app.rankers.base import RankingCandidate, RankingFinding, RankedFunction, RankingOutput


DEFAULT_WEIGHTS = {
    "static_evidence": 0.55,
    "dangerous_api": 0.20,
    "complexity": 0.20,
    "size": 0.05,
}
SEVERITY_WEIGHTS = {"ERROR": 4.0, "WARNING": 2.0, "INFO": 1.0}
CONFIDENCE_WEIGHTS = {"HIGH": 1.0, "MEDIUM": 0.7, "LOW": 0.4}
DANGEROUS_APIS = {
    "gets": 3, "system": 3, "popen": 3, "strcpy": 3, "strcat": 3, "sprintf": 3,
    "scanf": 2, "sscanf": 2, "memcpy": 2, "memmove": 2, "fopen": 2,
    "malloc": 1, "free": 1, "strncpy": 1, "snprintf": 1,
}


def _strip_comments_and_literals(code: str) -> str:
    """Small deterministic lexer: preserve newlines and remove comments/string contents."""
    output: list[str] = []
    index = 0
    state = "code"
    quote = ""
    while index < len(code):
        char = code[index]
        nxt = code[index + 1] if index + 1 < len(code) else ""
        if state == "code":
            if char == "/" and nxt == "/": state = "line_comment"; output.extend("  "); index += 2; continue
            if char == "/" and nxt == "*": state = "block_comment"; output.extend("  "); index += 2; continue
            if char in {'"', "'"}: state = "literal"; quote = char; output.append(" "); index += 1; continue
            output.append(char); index += 1; continue
        if state == "line_comment":
            if char == "\n": state = "code"; output.append("\n")
            else: output.append(" ")
            index += 1; continue
        if state == "block_comment":
            if char == "*" and nxt == "/": state = "code"; output.extend("  "); index += 2
            else: output.append("\n" if char == "\n" else " "); index += 1
            continue
        if char == "\\" and nxt: output.extend("  "); index += 2; continue
        if char == quote: state = "code"
        output.append("\n" if char == "\n" else " "); index += 1
    return "".join(output)


class SimpleRiskRanker:
    ranker_type = "simple-risk"
    version = "1.0"
    weights = DEFAULT_WEIGHTS

    def _static_evidence(self, findings: list[RankingFinding]) -> tuple[float, list[RankingFinding]]:
        unique: dict[str, RankingFinding] = {}
        for finding in findings:
            unique.setdefault(finding.finding_fingerprint, finding)
        evidence = list(unique.values())
        total = sum(
            SEVERITY_WEIGHTS.get(item.severity.upper(), 0.0)
            * CONFIDENCE_WEIGHTS.get((item.confidence or "").upper(), 0.5)
            for item in evidence
        )
        return min(1.0, total / 8.0), evidence

    def _code_features(self, code: str) -> tuple[float, list[dict], float, dict]:
        clean = _strip_comments_and_literals(code)
        api_hits = Counter(re.findall(r"\b([A-Za-z_]\w*)\s*\(", clean))
        dangerous = [
            {"name": name, "count": api_hits[name], "weight": weight}
            for name, weight in DANGEROUS_APIS.items() if api_hits[name]
        ]
        weighted_hits = sum(item["count"] * item["weight"] for item in dangerous)
        branch_count = sum(len(re.findall(rf"\b{keyword}\b", clean)) for keyword in ("if", "for", "while", "switch", "case", "catch"))
        branch_count += clean.count("?")
        logical_count = clean.count("&&") + clean.count("||")
        complexity_points = branch_count + 0.5 * logical_count
        return (
            min(1.0, weighted_hits / 8.0), dangerous,
            min(1.0, complexity_points / 15.0),
            {"branch_count": branch_count, "logical_operator_count": logical_count},
        )

    def rank(self, candidates, findings_by_function, context=None) -> RankingOutput:
        ranked: list[RankedFunction] = []
        for candidate in candidates:
            static_score, findings = self._static_evidence(findings_by_function.get(candidate.function_id, []))
            api_score, dangerous, complexity_score, complexity = self._code_features(candidate.code)
            size_score = min(1.0, max(0, candidate.line_count) / 200.0)
            score = min(1.0, max(0.0,
                self.weights["static_evidence"] * static_score
                + self.weights["dangerous_api"] * api_score
                + self.weights["complexity"] * complexity_score
                + self.weights["size"] * size_score
            ))
            evidence = {
                "static_findings": [{
                    "finding_id": item.finding_id, "rule_id": item.rule_id, "severity": item.severity,
                    "confidence": item.confidence, "message": item.message,
                } for item in findings],
                "dangerous_apis": dangerous,
                "complexity": complexity,
                "formula": {
                    "static_weight": self.weights["static_evidence"],
                    "dangerous_api_weight": self.weights["dangerous_api"],
                    "complexity_weight": self.weights["complexity"],
                    "size_weight": self.weights["size"],
                },
            }
            ranked.append(RankedFunction(
                candidate.function_id, round(score, 6), round(static_score, 6), round(api_score, 6),
                round(complexity_score, 6), round(size_score, 6), len(findings),
                sum(item["count"] for item in dangerous), evidence,
            ))
        ranked.sort(key=lambda item: (-item.risk_score, -item.finding_count, -item.dangerous_api_count, item.function_id))
        return RankingOutput(ranked)
