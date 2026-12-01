"""Self-contained finite automata and regular-expression compiler package."""

from .dfa import DFA, DFAResult
from .minimize import minimize_dfa
from .nfa import EPSILON, NFA, NFAResult
from .regex_compiler import OTHER, RegexCompiler, RegexSyntaxError
from .rules import (
    SIGMA,
    build_r1_dfa,
    build_r2_dfa,
    build_r3_nfa,
    build_r4_dfa,
    entered_accepting_steps,
)

__all__ = [
    "DFA",
    "DFAResult",
    "NFA",
    "NFAResult",
    "EPSILON",
    "OTHER",
    "SIGMA",
    "minimize_dfa",
    "RegexCompiler",
    "RegexSyntaxError",
    "build_r1_dfa",
    "build_r2_dfa",
    "build_r3_nfa",
    "build_r4_dfa",
    "entered_accepting_steps",
]
