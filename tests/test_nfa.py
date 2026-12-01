"""Unit tests for NFA, epsilon-closure, subset construction, max_states cap, and equivalence."""

from itertools import product

import pytest

from app.automata import EPSILON, NFA, build_r3_nfa, entered_accepting_steps


def test_nfa_r3_ends_with_and_no_q2_loop():
    nfa = build_r3_nfa()
    assert nfa.transitions.get("q2", {}) == {}

    for rejected in ["", "F", "FNNS", "FNNT", "FNNDN", "FSD"]:
        assert nfa.run(rejected).accepted is False, f"Expected reject for {rejected!r}"

    for accepted in ["FD", "FI", "FNND", "NFNNI", "FNNDFNI"]:
        assert nfa.run(accepted).accepted is True, f"Expected accept for {accepted!r}"

    res = nfa.run("FNND")
    assert res.trace == [
        frozenset({"q0"}),
        frozenset({"q0", "q1"}),
        frozenset({"q0", "q1"}),
        frozenset({"q0", "q1"}),
        frozenset({"q0", "q2"}),
    ]

    # Re-arming happens naturally because q2 has no outgoing transitions
    res_two = nfa.run("FNNDFNI")
    assert entered_accepting_steps(res_two.trace, nfa.accepting_states) == [4, 7]


def test_nfa_epsilon_closure_and_exhaustive_len8():
    # NFA with epsilon transitions: (a|b)* a (a|b)
    nfa = NFA(
        states=frozenset({"s0", "s1", "s2", "s3"}),
        alphabet=frozenset({"a", "b"}),
        transitions={
            "s0": {"a": frozenset({"s0", "s1"}), "b": frozenset({"s0"})},
            "s1": {EPSILON: frozenset({"s2"})},
            "s2": {"a": frozenset({"s3"}), "b": frozenset({"s3"})},
        },
        start_state="s0",
        accepting_states=frozenset({"s3"}),
    )
    assert nfa.epsilon_closure({"s1"}) == frozenset({"s1", "s2"})

    dfa = nfa.to_dfa()
    for length in range(9):
        for chars in product("ab", repeat=length):
            s = "".join(chars)
            assert nfa.run(s).accepted == dfa.run(s).accepted, f"Mismatch on {s!r}"


def test_subset_construction_max_states_cap():
    # (a|b)* a (a|b)(a|b)(a|b) -> 5 NFA states -> 16 DFA states
    nfa = NFA(
        states=frozenset({"q0", "q1", "q2", "q3", "q4"}),
        alphabet=frozenset({"a", "b"}),
        transitions={
            "q0": {"a": frozenset({"q0", "q1"}), "b": frozenset({"q0"})},
            "q1": {"a": frozenset({"q2"}), "b": frozenset({"q2"})},
            "q2": {"a": frozenset({"q3"}), "b": frozenset({"q3"})},
            "q3": {"a": frozenset({"q4"}), "b": frozenset({"q4"})},
        },
        start_state="q0",
        accepting_states=frozenset({"q4"}),
    )
    dfa = nfa.to_dfa(max_states=32)
    assert len(dfa.states) == 16

    with pytest.raises(ValueError, match="max_states"):
        nfa.to_dfa(max_states=10)
