
from __future__ import annotations

import argparse
import hashlib
import json
from collections import Counter, defaultdict
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Any, Dict, List, Optional


@dataclass
class DLQMessage:
    message_id: str
    failed_at: str
    source: str
    payload: Dict[str, Any]
    error_type: str
    error_message: str
    stack_fingerprint: Optional[str]
    retry_count: int


@dataclass
class TriageFinding:
    message_id: str
    category: str
    likely_cause: str
    pattern_key: str
    recurrence_count: int
    bug_likelihood: str
    reprocess_safety: str
    evidence: List[str]


@dataclass
class ReplayDecision:
    message_id: str
    allowed: bool
    reason: str
    replay_payload_hash: Optional[str]


def load_messages(path: Path) -> List[DLQMessage]:
    raw = json.loads(path.read_text(encoding="utf-8"))
    return [DLQMessage(**x) for x in raw]


def stable_payload_hash(payload: Dict[str, Any]) -> str:
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def classify_base(msg: DLQMessage) -> tuple[str, str]:
    et = msg.error_type.lower()
    em = msg.error_message.lower()

    if et in ("validationerror", "schemaerror") or "missing required" in em or "invalid enum" in em:
        return "bad_input", "payload_validation_failure"

    if et in ("jsondecodeerror", "unicodeerror") or "malformed" in em:
        return "bad_input", "malformed_payload"

    if et in ("keyerror", "attributeerror", "typeerror", "indexerror", "assertionerror"):
        return "application_bug", "unhandled_application_exception"

    if et in ("timeouterror", "connectionerror") or "timeout" in em or "connection refused" in em:
        return "dependency_failure", "transient_or_external_dependency_failure"

    if et in ("integrityerror",) or "duplicate key" in em or "unique constraint" in em:
        return "data_or_idempotency", "constraint_or_idempotency_failure"

    return "unknown", "unclassified_failure"


def pattern_key(msg: DLQMessage, category: str, cause: str) -> str:
    if msg.stack_fingerprint:
        return f"{category}:{cause}:stack:{msg.stack_fingerprint}"
    normalized = " ".join(msg.error_message.lower().split())
    return f"{category}:{cause}:error:{normalized[:120]}"


def triage(messages: List[DLQMessage], recurring_threshold: int = 3) -> List[TriageFinding]:
    preliminary = []
    counts = Counter()

    for msg in messages:
        category, cause = classify_base(msg)
        key = pattern_key(msg, category, cause)
        counts[key] += 1
        preliminary.append((msg, category, cause, key))

    findings = []

    for msg, category, cause, key in preliminary:
        recurrence = counts[key]
        evidence = [
            f"error_type={msg.error_type}",
            f"retry_count={msg.retry_count}",
            f"same_failure_signature_count={recurrence}",
        ]

        if category == "bad_input":
            if recurrence >= recurring_threshold:
                bug_likelihood = "medium"
                evidence.append("Repeated bad-input shape may indicate an upstream producer contract bug rather than isolated user data.")
            else:
                bug_likelihood = "low"
                evidence.append("Failure appears isolated and input-specific.")
            safety = "safe_after_payload_correction"

        elif category == "application_bug":
            bug_likelihood = "high" if recurrence >= recurring_threshold else "medium"
            safety = "blocked_until_code_fix_deployed"
            if recurrence >= recurring_threshold:
                evidence.append("Recurring identical stack/error signature strongly indicates a reproducible code defect.")

        elif category == "dependency_failure":
            bug_likelihood = "medium" if recurrence >= recurring_threshold else "low"
            safety = "safe_after_dependency_recovery_and_idempotency_check"
            if recurrence >= recurring_threshold:
                evidence.append("Repeated dependency failures may represent an outage or retry-policy problem.")

        elif category == "data_or_idempotency":
            bug_likelihood = "high" if recurrence >= recurring_threshold else "medium"
            safety = "requires_idempotency_and_side_effect_review"
            evidence.append("Constraint failures can indicate duplicate processing or replay-unsafe behavior.")

        else:
            bug_likelihood = "unknown"
            safety = "manual_review_required"

        findings.append(TriageFinding(
            message_id=msg.message_id,
            category=category,
            likely_cause=cause,
            pattern_key=key,
            recurrence_count=recurrence,
            bug_likelihood=bug_likelihood,
            reprocess_safety=safety,
            evidence=evidence,
        ))

    return findings


def summarize_patterns(findings: List[TriageFinding]) -> List[dict]:
    grouped: Dict[str, List[TriageFinding]] = defaultdict(list)
    for f in findings:
        grouped[f.pattern_key].append(f)

    out = []
    for key, rows in grouped.items():
        out.append({
            "pattern_key": key,
            "count": len(rows),
            "category": rows[0].category,
            "likely_cause": rows[0].likely_cause,
            "bug_likelihood": rows[0].bug_likelihood,
            "message_ids": [r.message_id for r in rows],
        })

    return sorted(out, key=lambda x: (-x["count"], x["pattern_key"]))


def can_reprocess(
    msg: DLQMessage,
    finding: TriageFinding,
    *,
    issue_resolved: bool,
    idempotency_verified: bool,
    payload_corrected: bool = False,
) -> ReplayDecision:
    if not issue_resolved:
        return ReplayDecision(msg.message_id, False, "underlying_issue_not_marked_resolved", None)

    if finding.category == "bad_input" and not payload_corrected:
        return ReplayDecision(msg.message_id, False, "bad_input_requires_corrected_payload", None)

    if finding.category in ("data_or_idempotency", "dependency_failure", "application_bug") and not idempotency_verified:
        return ReplayDecision(msg.message_id, False, "idempotency_or_side_effect_safety_not_verified", None)

    return ReplayDecision(
        msg.message_id,
        True,
        "approved_for_controlled_reprocessing",
        stable_payload_hash(msg.payload),
    )


def main():
    p = argparse.ArgumentParser(description="Triage DLQ messages and gate safe reprocessing.")
    p.add_argument("--messages", type=Path, required=True)
    p.add_argument("--out", type=Path, default=Path("diagnostic_output"))
    p.add_argument("--recurring-threshold", type=int, default=3)
    args = p.parse_args()

    args.out.mkdir(parents=True, exist_ok=True)

    messages = load_messages(args.messages)
    findings = triage(messages, args.recurring_threshold)
    patterns = summarize_patterns(findings)

    report = {
        "messages_analyzed": len(messages),
        "category_counts": dict(Counter(f.category for f in findings)),
        "high_bug_likelihood_messages": [f.message_id for f in findings if f.bug_likelihood == "high"],
        "patterns": patterns,
        "findings": [asdict(f) for f in findings],
    }

    (args.out/"triage_report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
