"""Unit tests for DFA validation, R1/R2/R4 constructors, trace helper, and JSON export."""

import pytest

from app.automata import (
    DFA,
    SIGMA,
    build_r1_dfa,
    build_r2_dfa,
    build_r4_dfa,
    entered_accepting_steps,
)


def test_dfa_totality_and_validation_errors():
    with pytest.raises(ValueError, match="empty"):
        DFA(frozenset(), SIGMA, {}, "q0", frozenset())

    with pytest.raises(ValueError, match="start_state"):
        DFA(frozenset({"q0"}), SIGMA, {"q0": {s: "q0" for s in SIGMA}}, "q1", frozenset())

    with pytest.raises(ValueError, match="accepting_states"):
        DFA(frozenset({"q0"}), SIGMA, {"q0": {s: "q0" for s in SIGMA}}, "q0", frozenset({"q9"}))

    # Missing symbol in transition table (non-total delta)
    incomplete_row = {s: "q0" for s in SIGMA if s != "N"}
    with pytest.raises(ValueError, match="Non-total"):
        DFA(frozenset({"q0"}), SIGMA, {"q0": incomplete_row}, "q0", frozenset())

    # Unknown target state
    bad_target = {s: "q0" for s in SIGMA}
    bad_target["F"] = "q_missing"
    with pytest.raises(ValueError, match="unknown state"):
        DFA(frozenset({"q0"}), SIGMA, {"q0": bad_target}, "q0", frozenset())


def test_r1_dfa_ends_with_and_configurable_k():
    dfa3 = build_r1_dfa(k=3)
    assert len(dfa3.states) == 4

    # "", k-1, broken streaks, and non-ending streaks
    for rejected in ["", "F", "FF", "FFNFF", "FFSF", "FFFN", "FFFS"]:
        assert dfa3.run(rejected).accepted is False, f"Expected reject for {rejected!r}"

    # k, >k, and prefix before streak
    for accepted in ["FFF", "FFFF", "NFFF", "SFFFF"]:
        assert dfa3.run(accepted).accepted is True, f"Expected accept for {accepted!r}"

    res = dfa3.run("FFF")
    assert res.final_state == "q3"
    assert res.trace == ["q0", "q1", "q2", "q3"]

    # Configurable k=2
    dfa2 = build_r1_dfa(k=2)
    assert len(dfa2.states) == 3
    assert dfa2.run("F").accepted is False
    assert dfa2.run("FF").accepted is True
    assert dfa2.run("FFN").accepted is False


def test_r2_dfa_access_denied_with_s_reset():
    dfa = build_r2_dfa(k=3)
    assert len(dfa.states) == 4

    assert dfa.run("").accepted is False
    assert dfa.run("DD").accepted is False
    assert dfa.run("DDSD").accepted is False
    assert dfa.run("DNDNS").accepted is False

    assert dfa.run("DDD").accepted is True
    assert dfa.run("DNDND").accepted is True
    assert dfa.run("DFNIDND").accepted is True
    assert dfa.run("SDDDN").accepted is True

    # k=2
    dfa2 = build_r2_dfa(k=2)
    assert dfa2.run("DSD").accepted is False
    assert dfa2.run("DFD").accepted is True


def test_r4_dfa_compromise_after_bruteforce():
    dfa = build_r4_dfa(k=3)
    assert len(dfa.states) == 5

    for rejected in ["", "FFS", "FFFSN", "FFFNF", "FFFF"]:
        assert dfa.run(rejected).accepted is False, f"Expected reject for {rejected!r}"

    for accepted in ["FFFS", "FFFFS", "NFFFS", "FFFSFFFS"]:
        assert dfa.run(accepted).accepted is True, f"Expected accept for {accepted!r}"


def test_entered_accepting_steps_helper():
    r1 = build_r1_dfa(k=3)
    # 50 consecutive F's -> enters accepting state once at step 3
    res_50 = r1.run("F" * 50)
    assert entered_accepting_steps(res_50.trace, r1.accepting_states) == [3]

    # Two bursts separated by N -> enters at step 3 and re-arms to enter again at step 7
    res_two = r1.run("FFFNFFF")
    assert entered_accepting_steps(res_two.trace, r1.accepting_states) == [3, 7]


def test_dfa_unknown_symbol_and_to_json():
    dfa = build_r1_dfa(k=3)
    with pytest.raises(ValueError, match="not in alphabet"):
        dfa.run("FX")

    exported = dfa.to_json()
    assert exported["type"] == "dfa"
    assert exported["start_state"] == "q0"
    assert exported["accepting_states"] == ["q3"]
    assert set(exported["states"]) == {"q0", "q1", "q2", "q3"}
    assert set(exported["alphabet"]) == SIGMA
    assert len(exported["transitions"]["q0"]) == len(SIGMA)
