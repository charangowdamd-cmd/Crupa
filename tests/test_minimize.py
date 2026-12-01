"""Unit tests for DFA minimisation and NFA == subset DFA == minimised DFA equivalence."""

from itertools import product

from app.automata import EPSILON, NFA, build_r3_nfa, minimize_dfa
from app.automata.dfa import DFA


def test_minimize_merges_equivalent_and_drops_unreachable():
    dfa = DFA(
        states=frozenset({"q0", "q1", "q2", "q3", "dead_unreach"}),
        alphabet=frozenset({"0", "1"}),
        transitions={
            "q0": {"0": "q1", "1": "q2"},
            "q1": {"0": "q1", "1": "q3"},
            "q2": {"0": "q1", "1": "q2"},
            "q3": {"0": "q3", "1": "q3"},
            "dead_unreach": {"0": "dead_unreach", "1": "dead_unreach"},
        },
        start_state="q0",
        accepting_states=frozenset({"q3"}),
    )
    min_dfa = minimize_dfa(dfa)
    assert len(min_dfa.states) == 3
    for length in range(9):
        for bits in product("01", repeat=length):
            s = "".join(bits)
            assert dfa.run(s).accepted == min_dfa.run(s).accepted


def test_nfa_subset_dfa_and_minimized_dfa_agree_exhaustive_len8():
    # (a|b)*abb with epsilon transition
    nfa = NFA(
        states=frozenset({"s0", "s1", "s2", "s3", "s4"}),
        alphabet=frozenset({"a", "b"}),
        transitions={
            "s0": {"a": frozenset({"s0", "s1"}), "b": frozenset({"s0"})},
            "s1": {EPSILON: frozenset({"s2"})},
            "s2": {"b": frozenset({"s3"})},
            "s3": {"b": frozenset({"s4"})},
        },
        start_state="s0",
        accepting_states=frozenset({"s4"}),
    )
    dfa = nfa.to_dfa()
    min_dfa = minimize_dfa(dfa)
    assert len(min_dfa.states) <= len(dfa.states)

    for length in range(9):
        for chars in product("ab", repeat=length):
            s = "".join(chars)
            expected = nfa.run(s).accepted
            assert dfa.run(s).accepted == expected
            assert min_dfa.run(s).accepted == expected


def test_r3_nfa_subset_and_minimized_agree_exhaustive_len6_all_sigma():
    nfa = build_r3_nfa()
    dfa = nfa.to_dfa()
    min_dfa = minimize_dfa(dfa)

    sigma = ("S", "F", "D", "I", "T", "N")
    for length in range(7):
        for syms in product(sigma, repeat=length):
            expected = nfa.run(syms).accepted
            assert dfa.run(syms).accepted == expected
            assert min_dfa.run(syms).accepted == expected


def test_r1_r2_r4_minimized_agree_exhaustive_len6_all_sigma():
    from app.automata import build_r1_dfa, build_r2_dfa, build_r4_dfa

    sigma = ("S", "F", "D", "I", "T", "N")
    for dfa in (build_r1_dfa(3), build_r2_dfa(3), build_r4_dfa(3)):
        min_dfa = minimize_dfa(dfa)
        for length in range(7):
            for syms in product(sigma, repeat=length):
                assert dfa.run(syms).accepted == min_dfa.run(syms).accepted
