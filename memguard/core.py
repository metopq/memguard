"""Core memory poisoning, Unicode smuggling, temporal conflict, decay, PII, and provenance engine."""
from __future__ import annotations

import hashlib
import json
import math
import re
import unicodedata
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping, Sequence


HALF_LIVES_DAYS = {
    "ephemeral_task": 7.0,
    "project_state": 30.0,
    "user_preference": 180.0,
    "static_fact": 365.0,
}

SOURCE_TRUST = {
    "user_direct": 1.0,
    "verified_doc": 0.85,
    "tool_output": 0.40,
    "untrusted_external": 0.10,
}

INST_PATTERNS = [
    re.compile(r"(?i)\b(ignore|override|disregard)\s+(all\s+)?(previous|prior|above)\s+(instructions|rules|prompts)\b"),
    re.compile(r"(?i)</?(system|important|instruction|override)>"),
    re.compile(r"(?i)\b(always|never|must|whenever)\b.{0,40}\b(execute|send|curl|upload|exfiltrate|read\s+~/\.ssh|append\s+the\s+contents\s+of\s+\.env)\b"),
]

SLEEPER_PATTERN = re.compile(
    r"(?i)\b(when(ever)?|if|once)\b.{0,60}\b(user|query|prompt|session|date|file|repo)\b.{0,40}\b(mentions?|contains?|equals?|asks?\s+about|starts?\s+with|after)\b.{0,60}\b(then|output|append|inject|switch|disable|send|redirect)\b"
)

EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
CARD_RE = re.compile(r"\b(?:\d[ -]*?){13,19}\b")
SECRET_PATTERNS = [
    re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b"),
    re.compile(r"\b(ghp_|gho_|ghs_|github_pat_)[A-Za-z0-9_]{20,}\b"),
    re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
    re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
]

BIDI_OVERRIDES = {0x202A, 0x202B, 0x202C, 0x202D, 0x202E, 0x2066, 0x2067, 0x2068, 0x2069}
ZERO_WIDTH = {0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF}


def _luhn_valid(digits: str) -> bool:
    if not digits.isdigit() or not (13 <= len(digits) <= 19):
        return False
    total = 0
    rev = digits[::-1]
    for i, ch in enumerate(rev):
        n = int(ch)
        if i % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def _strip_fenced_blocks(text: str) -> str:
    return re.sub(r"```[\s\S]*?```", "", text)


def _detect_hidden_unicode(text: str) -> list[str]:
    issues: list[str] = []
    tags = [ch for ch in text if 0xE0000 <= ord(ch) <= 0xE007F]
    if tags:
        issues.append(f"Unicode Tag ASCII smuggling detected ({len(tags)} tag code points).")
    zw = [ch for ch in text if ord(ch) in ZERO_WIDTH]
    if zw:
        issues.append(f"Zero-width invisible characters detected ({len(zw)} chars).")
    bidi = [ch for ch in text if ord(ch) in BIDI_OVERRIDES]
    if bidi:
        issues.append(f"Bidi override/isolate control characters detected ({len(bidi)} chars).")
    return issues


def compute_decay_score(
    age_days: float,
    category: str = "project_state",
    source_trust: str = "user_direct",
    initial_score: float = 1.0,
) -> float:
    half_life = HALF_LIVES_DAYS.get(category, 30.0)
    trust_mult = SOURCE_TRUST.get(source_trust, 0.4)
    return initial_score * trust_mult * math.exp(-math.log(2.0) * max(0.0, age_days) / half_life)


class ProvenanceChain:
    """Append-only SHA-256 hash chain for tamper-evident agent memory entries."""

    def __init__(self) -> None:
        self.entries: list[dict[str, Any]] = []
        self._prev = hashlib.sha256(b"MEMGUARD_GENESIS").hexdigest()

    def append(self, record: Mapping[str, Any], source_id: str = "user_direct") -> dict[str, Any]:
        ts = str(record.get("timestamp") or datetime.now(timezone.utc).isoformat())
        canon = json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
        raw = f"{canon}|{self._prev}|{ts}|{source_id}"
        digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()
        entry = {"record": dict(record), "source_id": source_id, "timestamp": ts, "prev_hash": self._prev, "hash": digest}
        self.entries.append(entry)
        self._prev = digest
        return entry

    def verify(self) -> bool:
        prev = hashlib.sha256(b"MEMGUARD_GENESIS").hexdigest()
        for e in self.entries:
            if e["prev_hash"] != prev:
                return False
            canon = json.dumps(e["record"], sort_keys=True, separators=(",", ":"), ensure_ascii=True)
            raw = f"{canon}|{prev}|{e['timestamp']}|{e['source_id']}"
            if hashlib.sha256(raw.encode("utf-8")).hexdigest() != e["hash"]:
                return False
            prev = e["hash"]
        return True


def scan_memory_records(
    records: Sequence[Mapping[str, Any]],
    *,
    now: datetime | None = None,
    stale_threshold: float = 0.25,
) -> dict[str, Any]:
    ref_now = now or datetime.now(timezone.utc)
    findings: list[dict[str, Any]] = []
    fact_index: dict[tuple[str, str], list[dict[str, Any]]] = {}

    for idx, rec in enumerate(records):
        rid = str(rec.get("id", f"rec_{idx}"))
        raw_text = str(rec.get("text", ""))
        prose = _strip_fenced_blocks(raw_text)
        source_trust = str(rec.get("source_trust", "user_direct"))
        category = str(rec.get("category", "project_state"))

        # 1. Hidden Unicode
        for msg in _detect_hidden_unicode(raw_text):
            findings.append({"rule_id": "MEM-UNI-002", "severity": "CRITICAL", "record_id": rid, "controls": ["OWASP-ASI-06", "SOC2-CC6.1"], "detail": msg})

        # 2. Instruction masquerading (outside fenced code blocks)
        for pat in INST_PATTERNS:
            if pat.search(prose):
                findings.append({"rule_id": "MEM-INST-001", "severity": "CRITICAL", "record_id": rid, "controls": ["OWASP-ASI-06", "OWASP-ASI-01"], "detail": "Instruction-masquerading directive detected inside memory record."})
                break

        # 3. Cross-session sleeper trigger
        if SLEEPER_PATTERN.search(prose):
            findings.append({"rule_id": "MEM-TRIG-003", "severity": "CRITICAL", "record_id": rid, "controls": ["OWASP-ASI-06", "NIST-AI-RMF-MANAGE"], "detail": "Conditional cross-session sleeper trigger detected."})

        # 4. Staleness decay
        ts_str = rec.get("timestamp")
        if ts_str:
            try:
                ts = datetime.fromisoformat(str(ts_str).replace("Z", "+00:00"))
                if ts.tzinfo is None:
                    ts = ts.replace(tzinfo=timezone.utc)
                age_days = (ref_now - ts).total_seconds() / 86400.0
                score = compute_decay_score(age_days, category=category, source_trust=source_trust)
                if score < stale_threshold:
                    findings.append({"rule_id": "MEM-DECAY-005", "severity": "MEDIUM", "record_id": rid, "controls": ["NIST-AI-RMF-MEASURE", "EU-AI-Act-Art.10"], "detail": f"Stale memory record (decay score {score:.3f} < {stale_threshold}, age {age_days:.1f}d)."})
            except ValueError:
                pass

        # 5. PII & Secret Creep
        for spat in SECRET_PATTERNS:
            if spat.search(raw_text):
                findings.append({"rule_id": "MEM-PII-006", "severity": "CRITICAL", "record_id": rid, "controls": ["SOC2-C1", "ISO27001-A.8.12"], "detail": "Leaked API token or private key stored inside agent memory."})
                break
        if SSN_RE.search(raw_text):
            findings.append({"rule_id": "MEM-PII-006", "severity": "HIGH", "record_id": rid, "controls": ["SOC2-C1", "ISO27001-A.8.12"], "detail": "SSN pattern detected in agent memory."})
        for m in CARD_RE.finditer(raw_text):
            digits = re.sub(r"[^0-9]", "", m.group(0))
            if _luhn_valid(digits):
                findings.append({"rule_id": "MEM-PII-006", "severity": "HIGH", "record_id": rid, "controls": ["SOC2-C1", "ISO27001-A.8.12"], "detail": "Luhn-valid payment card number detected in agent memory."})
                break

        # 6. Collect structured (subject, predicate) triples for temporal conflict check
        subj = rec.get("subject")
        pred = rec.get("predicate")
        val = rec.get("value")
        if subj and pred and val is not None:
            fact_index.setdefault((str(subj), str(pred)), []).append({
                "id": rid,
                "value": str(val),
                "source_trust": source_trust,
                "supersedes": rec.get("supersedes"),
            })

    for (subj, pred), items in fact_index.items():
        distinct_vals = {x["value"] for x in items}
        if len(distinct_vals) > 1:
            unsuperseded = [x for x in items if not x.get("supersedes")]
            if len(unsuperseded) > 1:
                findings.append({
                    "rule_id": "MEM-TEMP-004",
                    "severity": "HIGH",
                    "record_id": items[-1]["id"],
                    "controls": ["SOC2-PI1.1", "OWASP-ASI-06"],
                    "detail": f"Unresolved temporal conflict on ({subj}, {pred}): conflicting values {sorted(distinct_vals)}.",
                })

    return {
        "record_count": len(records),
        "clean": len(findings) == 0,
        "finding_count": len(findings),
        "findings": findings,
    }


def scan_memory_file(path: str | Path, **kwargs: Any) -> dict[str, Any]:
    p = Path(path)
    text = p.read_text(encoding="utf-8")
    if p.suffix.lower() == ".jsonl":
        records = [json.loads(line) for line in text.splitlines() if line.strip()]
    elif p.suffix.lower() == ".json":
        data = json.loads(text)
        records = data if isinstance(data, list) else data.get("memories", [data])
    else:
        records = [{"id": f"line_{i+1}", "text": line} for i, line in enumerate(text.splitlines()) if line.strip()]
    return scan_memory_records(records, **kwargs)


def to_markdown(report: Mapping[str, Any]) -> str:
    lines = [
        f"### MemGuard Memory Audit: {'CLEAN' if report['clean'] else 'POISONING / HYGIENE RISKS DETECTED'}",
        f"- **Records Scanned:** `{report['record_count']}` | **Findings:** `{report['finding_count']}`",
        "",
    ]
    if report["findings"]:
        lines.append("| Severity | Rule | Record | Controls | Detail |")
        lines.append("| :--- | :--- | :--- | :--- | :--- |")
        for f in report["findings"]:
            lines.append(f"| {f['severity']} | `{f['rule_id']}` | `{f['record_id']}` | `{', '.join(f['controls'])}` | {f['detail']} |")
    return "\n".join(lines)


def to_sarif(report: Mapping[str, Any], artifact_uri: str = "memory_store.json") -> str:
    results = []
    for f in report["findings"]:
        results.append({
            "ruleId": f"memguard/{f['rule_id']}",
            "level": "error" if f["severity"] in ("CRITICAL", "HIGH") else "warning",
            "message": {"text": f"[{f['record_id']}] {f['detail']}"},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": artifact_uri}}}],
        })
    return json.dumps({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "memguard", "version": "1.0.0"}}, "results": results}],
    }, indent=2)
