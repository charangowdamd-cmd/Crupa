"""Tests for rule loading, per-IP detection, alert-once semantics, LRU eviction, and labelled dataset."""

import json
from pathlib import Path

import pytest

from app.detection import (
    PerIPDetector,
    RuleValidationError,
    compile_rule,
    load_rules_from_file,
)
from app.parser import LogEvent, Tokenizer, parse_file, parse_stream

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_RULES_PATH = ROOT / "backend" / "rules" / "default_rules.json"


def _ev(line_no: int, ip: str, msg: str, status: int | None = None) -> LogEvent:
    raw = f"[2026-12-01 10:00:{line_no:02d}] {ip} - {msg}"
    return LogEvent(line_no, f"2026-12-01 10:00:{line_no:02d}", ip, msg, raw, status)


def test_per_ip_isolation_interleaved_failures():
    rules = load_rules_from_file(DEFAULT_RULES_PATH)
    detector = PerIPDetector(rules)

    alerts = []
    # Interleave 2 failures each from two IPs -> neither reaches 3
    for idx, ip in enumerate(["10.0.0.1", "10.0.0.2", "10.0.0.1", "10.0.0.2"], start=1):
        alerts.extend(detector.process_event(_ev(idx, ip, "User login failed")))
    assert alerts == []


def test_r1_50_line_streak_emits_exactly_one_alert_and_rearms():
    rules = load_rules_from_file(DEFAULT_RULES_PATH)
    detector = PerIPDetector(rules)

    alerts = []
    for i in range(1, 51):
        alerts.extend(detector.process_event(_ev(i, "192.168.1.10", "User login failed")))
    r1_alerts = [a for a in alerts if a.rule_id == "R1"]
    assert len(r1_alerts) == 1
    assert r1_alerts[0].line_numbers[-1] == 3

    # Streak broken by N or S does not fire; new 3-F streak re-arms and fires once
    assert detector.process_event(_ev(51, "192.168.1.10", "Normal event")) == []
    assert detector.process_event(_ev(52, "192.168.1.10", "User login failed")) == []
    assert detector.process_event(_ev(53, "192.168.1.10", "User login failed")) == []
    re_alerts = detector.process_event(_ev(54, "192.168.1.10", "User login failed"))
    assert [a.rule_id for a in re_alerts] == ["R1"]


def test_r1_streak_broken_by_s_and_n_and_r4_fires_on_s():
    rules = load_rules_from_file(DEFAULT_RULES_PATH)
    detector = PerIPDetector(rules)

    # F, F, S, F, F, N, F -> no R1, no R4
    seq = [
        "User login failed",
        "User login failed",
        "User login successful",
        "User login failed",
        "User login failed",
        "Health check",
        "User login failed",
    ]
    alerts = []
    for i, msg in enumerate(seq, start=1):
        alerts.extend(detector.process_event(_ev(i, "10.0.0.8", msg)))
    assert alerts == []

    # Now 3 F's followed immediately by S -> R1 then R4
    alerts2 = []
    for i, msg in enumerate(
        ["User login failed", "User login failed", "User login failed", "User login successful"],
        start=10,
    ):
        alerts2.extend(detector.process_event(_ev(i, "10.0.0.9", msg)))
    assert [a.rule_id for a in alerts2] == ["R1", "R4"]


def test_r3_nfa_sequences_and_state_set_trace():
    rules = load_rules_from_file(DEFAULT_RULES_PATH)
    detector = PerIPDetector(rules)

    # F N N D -> R3
    a1 = []
    for i, msg in enumerate(["User login failed", "Health check", "Health check", "Access denied"], start=1):
        a1.extend(detector.process_event(_ev(i, "10.0.1.1", msg)))
    assert [a.rule_id for a in a1] == ["R3"]
    assert isinstance(a1[0].state_trace[0], list)

    # F N I -> R3 (plus R5 line alert on the injection line)
    a2 = []
    for i, msg in enumerate(
        ["User login failed", "Health check", "GET /item?id=1 UNION SELECT 1"],
        start=1,
    ):
        a2.extend(detector.process_event(_ev(i, "10.0.1.2", msg)))
    assert {a.rule_id for a in a2} == {"R3", "R5"}

    # F S D -> NOT R3
    a3 = []
    for i, msg in enumerate(["User login failed", "User login successful", "Access denied"], start=1):
        a3.extend(detector.process_event(_ev(i, "10.0.1.3", msg)))
    assert a3 == []


def test_line_scope_r5_r6_and_disabled_rules_do_not_break_tokenizer():
    rules = load_rules_from_file(DEFAULT_RULES_PATH)
    # Disable R5 and R6; Tokenizer must still emit I and T for R3!
    modified = [
        compile_rule({**{
            "id": r.id,
            "name": r.name,
            "description": r.description,
            "type": r.rule_type,
            "scope": r.scope,
            "severity": r.severity,
            "enabled": False if r.id in ("R5", "R6") else r.enabled,
            "definition": r.raw_definition,
        }})
        for r in rules
    ]
    detector = PerIPDetector(modified, tokenizer=Tokenizer())
    assert detector.process_event(_ev(1, "10.0.2.1", "User login failed")) == []
    alerts = detector.process_event(_ev(2, "10.0.2.1", "GET /?q=1%20union%20select%20x"))
    assert [a.rule_id for a in alerts] == ["R3"]


def test_rule_validation_errors():
    with pytest.raises(RuleValidationError, match="Missing required"):
        compile_rule({"id": "X"})

    with pytest.raises(RuleValidationError, match="severity"):
        compile_rule({
            "id": "X", "name": "Bad", "type": "regex", "scope": "line",
            "severity": "Extreme", "enabled": True, "definition": {"pattern": "abc"},
        })

    with pytest.raises(RuleValidationError, match="scope"):
        compile_rule({
            "id": "X", "name": "Bad", "type": "regex", "scope": "sequence",
            "severity": "High", "enabled": True, "definition": {"pattern": "abc"},
        })

    with pytest.raises(RuleValidationError):
        compile_rule({
            "id": "X", "name": "Bad", "type": "regex", "scope": "line",
            "severity": "High", "enabled": True, "definition": {"pattern": "(unclosed"},
        })


def test_lru_eviction_does_not_crash_and_drops_evicted_state():
    rules = load_rules_from_file(DEFAULT_RULES_PATH)
    detector = PerIPDetector(rules, max_ips=2)

    # IP1 gets 2 failures, then IP2 and IP3 arrive -> IP1 evicted
    assert detector.process_event(_ev(1, "10.0.0.1", "User login failed")) == []
    assert detector.process_event(_ev(2, "10.0.0.1", "User login failed")) == []
    assert detector.process_event(_ev(3, "10.0.0.2", "Normal event")) == []
    assert detector.process_event(_ev(4, "10.0.0.3", "Normal event")) == []

    # IP1's 3rd failure starts fresh from q0 -> no R1 alert
    assert detector.process_event(_ev(5, "10.0.0.1", "User login failed")) == []


def test_sample_logs_and_labelled_dataset_ground_truth():
    rules = load_rules_from_file(DEFAULT_RULES_PATH)

    # normal.log -> 0 alerts
    normal_res = parse_file(ROOT / "sample_logs" / "normal.log")
    det_norm = PerIPDetector(rules)
    norm_alerts = [a for ev in normal_res.events for a in det_norm.process_event(ev)]
    assert norm_alerts == []

    # suspicious.log -> expected R1, R4, R5, R6, R2
    susp_res = parse_file(ROOT / "sample_logs" / "suspicious.log")
    det_susp = PerIPDetector(rules)
    susp_alerts = [a for ev in susp_res.events for a in det_susp.process_event(ev)]
    assert {(a.rule_id, a.source_ip) for a in susp_alerts} >= {
        ("R1", "192.168.1.10"),
        ("R4", "192.168.1.10"),
        ("R5", "10.0.0.9"),
        ("R6", "172.16.0.4"),
        ("R2", "192.168.1.50"),
    }

    # labelled_dataset.json (>= 5,000 lines, >= 60 expected alerts) exact match against ground truth
    dataset = json.loads((ROOT / "sample_logs" / "labelled_dataset.json").read_text(encoding="utf-8"))
    assert dataset["total_lines"] >= 5000
    assert len(dataset["expected_alerts"]) >= 60
    parsed = parse_stream(dataset["lines"])
    assert parsed.malformed_count == 0

    det_ds = PerIPDetector(rules)
    detected = []
    for ev in parsed.events:
        for alert in det_ds.process_event(ev):
            detected.append({
                "rule_id": alert.rule_id,
                "source_ip": alert.source_ip,
                "line_no": alert.line_numbers[-1],
            })
    assert detected == dataset["expected_alerts"]
