"""Differential tests for RegexCompiler against Python `re` (oracle only)."""

import random
import re

import pytest

from app.automata import RegexCompiler, RegexSyntaxError


def _generate_corpus(seed: int = 42, count: int = 60) -> list[str]:
    rng = random.Random(seed)
    tokens = [
        "union", "select", " ", "\t", "or", "1=1", "'--", "drop", "table",
        "../", "..\\", "%2e%2e%2f", "abc", "123", "_", "FOO", "bar", "baz",
        "qux", "\n", "é", "—", "/", ".", "0", "9",
    ]
    corpus = ["", "é—nonascii", "GET /item?id=1 UNION SELECT password FROM users", "GET /../../etc/passwd"]
    for _ in range(count):
        k = rng.randint(1, 6)
        corpus.append("".join(rng.choice(tokens) for _ in range(k)))
    return corpus


@pytest.mark.parametrize(
    "pattern,ignore_case",
    [
        (r"(union\s+select|or\s+1=1|'--|drop\s+table)", True),
        (r"(\.\./|\.\.\\|%2e%2e%2f)", True),
        (r"[a-z]+[0-9]?_ok", False),
        (r"foo.bar|baz+qux*", True),
        (r"[^0-9]+", False),
        (r"a(b|c)*d", False),
    ],
)
def test_regex_search_and_fullmatch_against_re_oracle(pattern: str, ignore_case: bool):
    compiler = RegexCompiler()
    search_dfa = compiler.compile(pattern, ignore_case=ignore_case, search_mode=True)
    exact_dfa = compiler.compile(pattern, ignore_case=ignore_case, search_mode=False)
    flags = re.IGNORECASE if ignore_case else 0
    corpus = _generate_corpus()

    for text in corpus:
        assert compiler.search(search_dfa, text) == bool(re.search(pattern, text, flags)), (
            f"search mismatch for {pattern!r} on {text!r}"
        )
        assert compiler.fullmatch(exact_dfa, text) == bool(re.fullmatch(pattern, text, flags)), (
            f"fullmatch mismatch for {pattern!r} on {text!r}"
        )


def _generate_random_pattern(rng: random.Random) -> str:
    atoms = ["a", "b", "c", "1", r"\s", r"\d", ".", "[a-c]", "[^0-9]", r"\."]
    quantifiers = ["", "", "", "*", "+", "?"]

    def make_seq() -> str:
        n = rng.randint(1, 3)
        parts = []
        for _ in range(n):
            atom = rng.choice(atoms)
            q = rng.choice(quantifiers)
            parts.append(f"{atom}{q}")
        return "".join(parts)

    if rng.random() < 0.4:
        return f"({make_seq()}|{make_seq()})"
    return make_seq()


def test_random_regex_differential_against_re():
    rng = random.Random(12345)
    compiler = RegexCompiler()
    chars = ["a", "b", "c", "A", "B", "0", "1", " ", "\t", ".", "x", "é", "—", "中"]
    strings = [""] + [
        "".join(rng.choice(chars) for _ in range(rng.randint(1, 8)))
        for _ in range(40)
    ]

    for i in range(25):
        pattern = _generate_random_pattern(rng)
        ignore_case = (i % 2 == 0)
        search_dfa = compiler.compile(pattern, ignore_case=ignore_case, search_mode=True)
        exact_dfa = compiler.compile(pattern, ignore_case=ignore_case, search_mode=False)
        flags = re.IGNORECASE if ignore_case else 0
        for s in strings:
            assert compiler.search(search_dfa, s) == bool(re.search(pattern, s, flags)), (
                f"search mismatch pattern={pattern!r} ignore_case={ignore_case} s={s!r}"
            )
            assert compiler.fullmatch(exact_dfa, s) == bool(re.fullmatch(pattern, s, flags)), (
                f"fullmatch mismatch pattern={pattern!r} ignore_case={ignore_case} s={s!r}"
            )


def test_regex_non_ascii_safe_and_other_class():
    from app.automata import OTHER

    compiler = RegexCompiler()
    dfa = compiler.compile(r"alert\s+user", ignore_case=True, search_mode=True)
    assert OTHER in dfa.alphabet
    assert compiler.search(dfa, "ALERT   user — 🚀") is True
    assert compiler.search(dfa, "éàü中文 — 🚀") is False


def test_regex_syntax_errors_and_guard_limits():
    compiler = RegexCompiler()
    with pytest.raises(RegexSyntaxError):
        compiler.compile("(abc")
    with pytest.raises(RegexSyntaxError):
        compiler.compile("[a-z")
    with pytest.raises(RegexSyntaxError):
        compiler.compile("a**b")
    with pytest.raises(RegexSyntaxError):
        compiler.compile("*abc")

    # MAX_PATTERN_LEN guard
    with pytest.raises(RegexSyntaxError, match="Pattern length"):
        compiler.compile("a" * (compiler.MAX_PATTERN_LEN + 1))

    # MAX_NFA_STATES guard (each 'a?' creates 4 Thompson states -> 128 * 4 = 512 + root)
    with pytest.raises(RegexSyntaxError, match="NFA state count"):
        compiler.compile("a?" * 128)
