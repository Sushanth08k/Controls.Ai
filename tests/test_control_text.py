"""Threshold extraction: values must come from the control text however it is wrapped or worded."""

import re

import pytest

from conftest import LENIENT_TEXT, STANDARD_TEXT, STRICT_TEXT, TARGETED_TEXT, TIGHTENED_TEXT
from core.policy_parser import parse_policy_specification

KEYS = ("sla_kev", "sla_critical", "sla_high", "sla_medium", "sla_low", "exception_max_days",
        "escalation_business_days", "daily_scan_max_age_days", "weekly_scan_max_age_days")
EXPECTED = {
    LENIENT_TEXT: (30, 30, 90, 120, 180, 120, 3, 3, 14),
    STANDARD_TEXT: (7, 14, 30, 90, 120, 90, 2, 3, 7),
    STRICT_TEXT: (1, 3, 7, 14, 30, 30, 1, 1, 3),
    TARGETED_TEXT: (7, 14, 30, 30, 120, 90, 2, 3, 7),
    TIGHTENED_TEXT: (7, 14, 30, 30, 120, 65, 2, 2, 3),
}


def parse(text):
    return parse_policy_specification(text, default_archetype="A")


def values(text):
    rules = parse(text)["rules_object"]
    return tuple(rules[k] for k in KEYS)


@pytest.mark.parametrize("text", EXPECTED, ids=lambda t: t.splitlines()[0].split("- ")[-1])
def test_values_survive_a_line_break_at_any_word(text):
    assert values(text) == EXPECTED[text]
    lines = text.splitlines()
    for i, line in enumerate(lines[1:], 1):
        words = line.split(" ")
        for cut in range(2, len(words)):
            wrapped = lines[:i] + [" ".join(words[:cut]), " ".join(words[cut:])] + lines[i + 1:]
            assert values("\n".join(wrapped)) == EXPECTED[text], wrapped[i:i + 2]


@pytest.mark.parametrize("width", [30, 45, 60, 72])
def test_values_survive_a_narrow_page(width):
    import textwrap
    for text, expected in EXPECTED.items():
        assert values("\n".join(textwrap.fill(ln, width) for ln in text.splitlines())) == expected


def test_uploaded_pdf_layout_reports_120_not_90():
    text = ("VULNERABILITY MANAGEMENT STANDARD - LENIENT\n1. Critical vulnerabilities must be remediated within 30 days of\n"
            "identification.\n8. Exceptions require approval and a compensating control and expire\nwithin 120 days.\n"
            "9. SLA breaches escalated to the asset owner's manager within 3\nbusiness days.")
    r = parse(text)
    assert r["rules_object"]["exception_max_days"] == 120
    assert r["exceptions"][0]["max_expiry_days"] == 120
    assert next(x for x in r["structured_rules"] if x.get("rule_type") == "EXCEPTION_GOVERNANCE")["max_expiry_days"] == 120


BASE = "1. Critical vulnerabilities must be remediated within 14 days.\n2. {}\n3. High vulnerabilities must be remediated within 33 days."


@pytest.mark.parametrize("clause,key,expected", [
    ("Exceptions must expire within 65 days.", "exception_max_days", 65),
    ("Exceptions are valid for a maximum of 65 days.", "exception_max_days", 65),
    ("Exceptions may not exceed 65 days.", "exception_max_days", 65),
    ("Exceptions expire after a 65-day period.", "exception_max_days", 65),
    ("Exceptions expire within sixty (60) calendar days.", "exception_max_days", 60),
    ("Exceptions require approval. They expire within 65 days.", "exception_max_days", 65),
    ("Exceptions must be approved within 5 days and expire within 65 days.", "exception_max_days", 65),
    ("Exceptions for critical findings expire within 45 days.", "exception_max_days", 45),
    ("Exceptions (see section 4) expire within 2 months.", "exception_max_days", 60),
    ("Within 65 days, all exceptions must expire.", "exception_max_days", 65),
    ("SLA breaches must be escalated within 4 business days to the owner's manager.", "escalation_business_days", 4),
    ("Within 4 working days, breaches are escalated to the manager.", "escalation_business_days", 4),
    ("Overdue critical findings are escalated within 48 hours.", "escalation_business_days", 2),
    ("SLA breaches are escalated within one business day.", "escalation_business_days", 1),
    ("Known Exploited Vulnerabilities (CISA BOD 22-01) must be fixed within 5 days.", "sla_kev", 5),
    ("Critical KEV findings must be patched within 72 hours.", "sla_kev", 3),
    ("Low vulnerabilities must be remediated within 12 weeks.", "sla_low", 84),
    ("Moderate vulnerabilities must be remediated within 55 days.", "sla_medium", 55),
    ("Assets scanned daily must have a successful scan within 4 days.", "daily_scan_max_age_days", 4),
    ("Weekly scans: no more than 9 days between scans.", "weekly_scan_max_age_days", 9),
])
def test_alternative_wordings(clause, key, expected):
    r = parse(BASE.format(clause))
    rules = r["rules_object"]
    assert rules[key] == expected
    assert (rules["sla_critical"], rules["sla_high"]) == (14, 33)      # neighbours are not disturbed
    assert r["ambiguities"] == []


def test_one_line_and_reversed_formats():
    assert values("Critical: 5 days, High: 10 days, Medium: 20 days, Low: 40 days, KEV: 2 days")[:5] == (2, 5, 10, 20, 40)
    assert values("Remediate within 7 days for critical, 21 days for high and 50 days for medium.")[1:4] == (7, 21, 50)
    assert values("Critical SLA: 1 day\nHigh SLA: 2 days")[1:3] == (1, 2)


def test_sla_clause_that_mentions_an_exception_stays_an_sla():
    r = parse("1. Critical vulnerabilities without an exception must be remediated within 11 days.\n2. Exceptions expire within 65 days.")
    assert (r["rules_object"]["sla_critical"], r["rules_object"]["exception_max_days"]) == (11, 65)


def test_defaults_are_reported_and_complete_text_reports_none():
    assert parse(TIGHTENED_TEXT)["defaults_used"] == []
    notes = " ".join(parse("Critical vulnerabilities must be remediated within 14 days.")["defaults_used"])
    for label in ("KEV", "Exception expiry", "Escalation window", "Daily scan", "Weekly scan", "High", "Medium", "Low"):
        assert label in notes


def test_summary_lists_only_what_the_text_says():
    d = parse("Critical vulnerabilities must be remediated within 14 days.")["description"]
    assert "Critical (14d)" in d and not re.search("High|Medium|Low|KEV", d)


def test_conflicting_values_are_flagged():
    r = parse("Critical vulnerabilities must be remediated within 14 days.\nExceptions expire within 65 days.\nExceptions expire within 80 days.")
    assert r["rules_object"]["exception_max_days"] == 65
    assert "65d, 80d" in r["ambiguities"][0]["description"]
