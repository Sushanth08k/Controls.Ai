"""Threshold extraction from vulnerability control text.

Text from PDFs and Word files wraps clauses across lines and people word the same rule in different
ways, so clauses are rebuilt and durations normalised to days before any value is read.
A value that cannot be found is left empty; callers decide on (and report) the default.
"""

from __future__ import annotations

import math
import re

_CLAUSE_START = re.compile(r"^\s*(?:\(?\d+(?:\.\d+)*[.)]\s|\d+(?:\.\d+)+\s|[-*•▪●]\s|[a-z][.)]\s)", re.I)

_NUMBER_WORDS = {
    "one": 1, "two": 2, "three": 3, "four": 4, "five": 5, "six": 6, "seven": 7, "eight": 8, "nine": 9,
    "ten": 10, "eleven": 11, "twelve": 12, "thirteen": 13, "fourteen": 14, "fifteen": 15, "twenty": 20,
    "thirty": 30, "forty-five": 45, "forty": 40, "sixty": 60, "ninety": 90,
}
_UNIT = r"(?:hours?|days?|weeks?|months?|years?)"
_QUALIFIER = r"(?:calendar|consecutive|business|working)"

_DAYS = r"(\d+)\s*(?:business\s+)?days?\b"
_SEVERITY = {
    "CRITICAL": r"\bcritical\b",
    "HIGH": r"\bhigh\b",
    "MEDIUM": r"\b(?:medium|moderate)\b",
    "LOW": r"\blow\b",
    "KEV": r"(?:known\s+exploited(?:\s+vulnerabilit(?:y|ies))?|\bkevs?\b)",
}
_ANY_SEVERITY = "|".join(_SEVERITY.values())
_EXCEPTION = r"\b(?:exceptions?|waivers?)\b"
_ESCALATION = r"\bescalat\w*"
_FIX_VERB = r"\b(?:remediated?|patched|fixed|resolved|mitigated)\b"
_EXPIRY = (
    r"(?:\bexpir\w*|\bvalid\w*|\bexceed\w*|\bmaximum\b|\bmax\b|\bduration\b|\blimit\w*|\blasts?\b"
    r"|\blonger\b|\bup\s+to\b|\blapses?\b|\bgranted\s+for\b|\ballowed\s+for\b)"
)


def unwrap_lines(text: str) -> list[str]:
    """Join lines that a PDF / Word export wrapped in the middle of a clause."""
    raw = [ln.strip() for ln in re.split(r"[\r\n]+", text) if ln.strip()]
    numbered = sum(1 for ln in raw if _CLAUSE_START.match(ln)) >= 2
    out: list[str] = []
    for ln in raw:
        prev = out[-1] if out else ""
        starts_new = bool(_CLAUSE_START.match(ln))
        prev_open = bool(prev) and prev[-1] not in ".;:!?"
        # A lower-case word, number or bracket cannot start a clause; in a numbered document any
        # unnumbered line following an unfinished numbered clause is a continuation of it.
        continues = bool(re.match(r"[a-z\d(]", ln)) or (numbered and bool(_CLAUSE_START.match(prev)))
        if out and not starts_new and prev_open and continues:
            out[-1] = f"{prev} {ln}"
        else:
            out.append(ln)
    return out


def _normalise_durations(line: str) -> str:
    """Express every duration as '<n> days' or '<n> business days'."""
    s = re.sub(rf"\b[a-z-]+\s*\((\d+)\)\s*(?={_QUALIFIER}?\s*{_UNIT}\b)", r"\1 ", line, flags=re.I)
    s = re.sub(rf"\((\d+)\)\s*(?={_QUALIFIER}?\s*{_UNIT}\b)", r"\1 ", s, flags=re.I)
    words = "|".join(sorted(_NUMBER_WORDS, key=len, reverse=True))
    s = re.sub(
        rf"\b({words})(?=[\s-]+(?:{_QUALIFIER}[\s-]+)?{_UNIT}\b)",
        lambda m: str(_NUMBER_WORDS[m.group(1).lower()]), s, flags=re.I,
    )
    s = re.sub(rf"(\d+)\s*-\s*(?=(?:{_QUALIFIER}[\s-]+)?{_UNIT}\b)", r"\1 ", s, flags=re.I)
    s = re.sub(r"(\d+)\s+working\s+days?\b", r"\1 business days", s, flags=re.I)
    s = re.sub(r"(\d+)\s+(?:calendar|consecutive)\s+(?=\w+)", r"\1 ", s, flags=re.I)
    s = re.sub(r"(\d+)\s*hours?\b", lambda m: f"{max(1, math.ceil(int(m.group(1)) / 24))} days", s, flags=re.I)
    for unit, factor in (("weeks?", 7), ("months?", 30), ("years?", 365)):
        s = re.sub(rf"(\d+)\s*{unit}\b", lambda m, f=factor: f"{int(m.group(1)) * f} days", s, flags=re.I)
    return s


def _clauses(text: str) -> list[str]:
    out: list[str] = []
    for ln in unwrap_lines(text):
        body = re.sub(_CLAUSE_START, "", ln)
        # Several sentences on one line are separate clauses.
        out.extend(p for p in re.split(r"(?<=[a-z)])[.;]\s+(?=[A-Z0-9(])", _normalise_durations(body)) if p.strip())
    return out


def _find(clause: str, keyword: str) -> int | None:
    """Days that belong to `keyword` within one clause."""
    # "7 days for critical and 30 days for high"
    m = re.search(rf"{_DAYS}\s+for\s+(?:all\s+|any\s+)?(?:{keyword})", clause, re.I)
    if m:
        return int(m.group(1))
    durations = re.findall(_DAYS, clause, re.I)
    if not durations or not re.search(keyword, clause, re.I):
        return None
    if len(durations) == 1:
        return int(durations[0])
    if re.search(rf"{_DAYS}\s+for\s+(?:all\s+|any\s+)?(?:{_ANY_SEVERITY}|daily|weekly)", clause, re.I):
        return None
    # Several durations: the first one after the keyword.
    k = re.search(keyword, clause, re.I)
    m = re.search(_DAYS, clause[k.end():], re.I) if k else None
    return int(m.group(1)) if m else None


def _is_about(clause: str, topic: str) -> bool:
    """True when the clause's (single) duration belongs to `topic` rather than to a remediation SLA."""
    t = re.search(topic, clause, re.I)
    d = re.search(_DAYS, clause, re.I)
    if not t or not d:
        return False
    if t.start() < d.start():
        return not re.search(_FIX_VERB, clause[t.end():d.start()], re.I)
    return not re.search(_ANY_SEVERITY, clause, re.I)


def extract_thresholds(text: str) -> dict[str, list[int]]:
    """Every value found per threshold, in document order. An empty list means "not in the text"."""
    found: dict[str, list[int]] = {k: [] for k in (*_SEVERITY, "EXCEPTION", "ESCALATION", "DAILY_SCAN", "WEEKLY_SCAN")}

    def add(key: str, value: int | None) -> None:
        if value is not None and value > 0:
            found[key].append(value)

    for clause in _clauses(text):
        single = len(re.findall(_DAYS, clause, re.I)) == 1
        is_exc, is_esc = _is_about(clause, _EXCEPTION), _is_about(clause, _ESCALATION)
        is_scan = bool(re.search(r"\bscan", clause, re.I) and re.search(r"\b(?:daily|weekly)\b", clause, re.I))

        if is_scan:
            add("DAILY_SCAN", _find(clause, r"\bdaily\b"))
            add("WEEKLY_SCAN", _find(clause, r"\bweekly\b"))
        if is_esc:
            add("ESCALATION", _find(clause, _ESCALATION))
        # The expiry may sit in the sentence after "Exceptions require ...": "They expire within 65 days".
        expiry_only = bool(re.search(r"\bexpir", clause, re.I)) and not re.search(_ANY_SEVERITY, clause, re.I)
        if (is_exc or expiry_only) and re.search(_EXPIRY, clause, re.I):
            add("EXCEPTION", _find(clause, _EXPIRY))

        # A clause whose only duration is an exception / escalation / scan limit is not an SLA,
        # even if it names a severity ("Exceptions for critical findings expire within 30 days").
        if single and (is_exc or is_esc or is_scan):
            continue
        for sev, pattern in _SEVERITY.items():
            if sev != "KEV" and single and re.search(_SEVERITY["KEV"], clause, re.I):
                continue
            add(sev, _find(clause, pattern))
    return found
