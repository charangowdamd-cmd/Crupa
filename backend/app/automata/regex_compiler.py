"""Regular-expression to NFA (Thompson) to DFA compiler without Python `re`."""

from __future__ import annotations

from dataclasses import dataclass

from .dfa import DFA
from .minimize import minimize_dfa
from .nfa import EPSILON, NFA

OTHER = "<OTHER>"

_WHITESPACE = frozenset(" \t\n\r\f\v")
_DIGITS = frozenset("0123456789")
_WORD_CHARS = frozenset(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_"
)


class RegexSyntaxError(ValueError):
    """Raised when a regular expression is malformed or exceeds resource limits."""


@dataclass(frozen=True)
class _Empty:
    pass


@dataclass(frozen=True)
class _CharSet:
    chars: frozenset[str]
    negated: bool = False


@dataclass(frozen=True)
class _Concat:
    parts: tuple[_Node, ...]


@dataclass(frozen=True)
class _Union:
    branches: tuple[_Node, ...]


@dataclass(frozen=True)
class _Repeat:
    node: _Node
    min_rep: int
    max_rep: int | None  # None means unbounded (*)


_Node = _Empty | _CharSet | _Concat | _Union | _Repeat


def _expand_case(chars: frozenset[str], ignore_case: bool) -> frozenset[str]:
    if not ignore_case:
        return chars
    out = set(chars)
    for ch in chars:
        if ch.isalpha():
            out.add(ch.lower())
            out.add(ch.upper())
    return frozenset(out)


class _Parser:
    def __init__(self, pattern: str, ignore_case: bool) -> None:
        self.pattern = pattern
        self.ignore_case = ignore_case
        self.pos = 0

    def parse(self) -> _Node:
        if not self.pattern:
            return _Empty()
        node = self._parse_union()
        if self.pos != len(self.pattern):
            raise RegexSyntaxError(
                f"Unexpected character {self.pattern[self.pos]!r} at position {self.pos}"
            )
        return node

    def _peek(self) -> str | None:
        return self.pattern[self.pos] if self.pos < len(self.pattern) else None

    def _advance(self) -> str:
        ch = self.pattern[self.pos]
        self.pos += 1
        return ch

    def _parse_union(self) -> _Node:
        branches = [self._parse_concat()]
        while self._peek() == "|":
            self._advance()
            branches.append(self._parse_concat())
        return branches[0] if len(branches) == 1 else _Union(tuple(branches))

    def _parse_concat(self) -> _Node:
        parts: list[_Node] = []
        while (ch := self._peek()) is not None and ch not in (")", "|"):
            parts.append(self._parse_quantified())
        if not parts:
            return _Empty()
        return parts[0] if len(parts) == 1 else _Concat(tuple(parts))

    def _parse_quantified(self) -> _Node:
        atom = self._parse_atom()
        ch = self._peek()
        if ch == "*":
            self._advance()
            node: _Node = _Repeat(atom, 0, None)
        elif ch == "+":
            self._advance()
            node = _Repeat(atom, 1, None)
        elif ch == "?":
            self._advance()
            node = _Repeat(atom, 0, 1)
        else:
            node = atom

        if self._peek() in ("*", "+", "?"):
            raise RegexSyntaxError(
                f"Multiple quantifiers at position {self.pos} are not supported"
            )
        return node

    def _parse_atom(self) -> _Node:
        ch = self._peek()
        if ch is None:
            raise RegexSyntaxError("Unexpected end of pattern")
        if ch in ("*", "+", "?"):
            raise RegexSyntaxError(f"Nothing to repeat at position {self.pos}")
        if ch == "(":
            self._advance()
            if self.pattern[self.pos : self.pos + 2] == "?:":
                self.pos += 2
            inner = self._parse_union()
            if self._peek() != ")":
                raise RegexSyntaxError("Unclosed '(' in pattern")
            self._advance()
            return inner
        if ch == "[":
            return self._parse_char_class()
        if ch == ".":
            self._advance()
            return _CharSet(frozenset({"\n"}), negated=True)
        if ch == "\\":
            return self._parse_escape_node()
        self._advance()
        return _CharSet(_expand_case(frozenset({ch}), self.ignore_case))

    def _parse_escape_chars(self) -> frozenset[str]:
        self._advance()  # consume '\'
        ch = self._peek()
        if ch is None:
            raise RegexSyntaxError("Trailing backslash in pattern")
        self._advance()
        if ch == "s":
            return _WHITESPACE
        if ch == "d":
            return _DIGITS
        if ch == "w":
            return _WORD_CHARS
        if ch == "n":
            return frozenset({"\n"})
        if ch == "t":
            return frozenset({"\t"})
        if ch == "r":
            return frozenset({"\r"})
        return _expand_case(frozenset({ch}), self.ignore_case)

    def _parse_escape_node(self) -> _CharSet:
        return _CharSet(self._parse_escape_chars())

    def _parse_char_class(self) -> _CharSet:
        self._advance()  # consume '['
        negated = False
        if self._peek() == "^":
            negated = True
            self._advance()

        chars: set[str] = set()
        first = True
        while (ch := self._peek()) is not None:
            if ch == "]" and not first:
                self._advance()
                return _CharSet(_expand_case(frozenset(chars), self.ignore_case), negated=negated)
            first = False
            if ch == "\\":
                chars.update(self._parse_escape_chars())
            else:
                start_ch = self._advance()
                if self._peek() == "-" and self.pos + 1 < len(self.pattern) and self.pattern[self.pos + 1] != "]":
                    self._advance()  # consume '-'
                    end_ch = self._advance()
                    if ord(start_ch) > ord(end_ch):
                        raise RegexSyntaxError(
                            f"Invalid character range {start_ch}-{end_ch}"
                        )
                    for code in range(ord(start_ch), ord(end_ch) + 1):
                        chars.add(chr(code))
                else:
                    chars.add(start_ch)
        raise RegexSyntaxError("Unclosed '[' in character class")


def _collect_explicit_chars(node: _Node) -> set[str]:
    if isinstance(node, _Empty):
        return set()
    if isinstance(node, _CharSet):
        return set(node.chars)
    if isinstance(node, _Concat):
        out: set[str] = set()
        for part in node.parts:
            out.update(_collect_explicit_chars(part))
        return out
    if isinstance(node, _Union):
        out = set()
        for branch in node.branches:
            out.update(_collect_explicit_chars(branch))
        return out
    if isinstance(node, _Repeat):
        return _collect_explicit_chars(node.node)
    return set()


class RegexCompiler:
    """Compile a regular-expression subset via Thompson NFA and subset construction."""

    MAX_PATTERN_LEN = 256
    MAX_NFA_STATES = 512

    def compile_to_nfa(
        self,
        pattern: str,
        ignore_case: bool = True,
        search_mode: bool = True,
    ) -> NFA:
        if len(pattern) > self.MAX_PATTERN_LEN:
            raise RegexSyntaxError(
                f"Pattern length {len(pattern)} exceeds limit {self.MAX_PATTERN_LEN}"
            )
        ast = _Parser(pattern, ignore_case=ignore_case).parse()
        explicit = _collect_explicit_chars(ast)
        alphabet = frozenset(explicit | {OTHER})

        transitions: dict[str, dict[str, set[str]]] = {}
        state_counter = 0

        def new_state() -> str:
            nonlocal state_counter
            if state_counter >= self.MAX_NFA_STATES:
                raise RegexSyntaxError(
                    f"NFA state count exceeds limit {self.MAX_NFA_STATES}"
                )
            name = f"s{state_counter}"
            state_counter += 1
            transitions[name] = {}
            return name

        def add_edge(src: str, sym: str, dst: str) -> None:
            transitions[src].setdefault(sym, set()).add(dst)

        def build(node: _Node) -> tuple[str, str]:
            if isinstance(node, _Empty):
                s = new_state()
                e = new_state()
                add_edge(s, EPSILON, e)
                return s, e

            if isinstance(node, _CharSet):
                s = new_state()
                e = new_state()
                targets = (alphabet - node.chars) if node.negated else node.chars
                for sym in targets:
                    add_edge(s, sym, e)
                return s, e

            if isinstance(node, _Concat):
                s, prev_end = build(node.parts[0])
                for part in node.parts[1:]:
                    ps, pe = build(part)
                    add_edge(prev_end, EPSILON, ps)
                    prev_end = pe
                return s, prev_end

            if isinstance(node, _Union):
                s = new_state()
                e = new_state()
                for branch in node.branches:
                    bs, be = build(branch)
                    add_edge(s, EPSILON, bs)
                    add_edge(be, EPSILON, e)
                return s, e

            if isinstance(node, _Repeat):
                s = new_state()
                e = new_state()
                bs, be = build(node.node)
                if node.min_rep == 0 and node.max_rep is None:  # *
                    add_edge(s, EPSILON, bs)
                    add_edge(s, EPSILON, e)
                    add_edge(be, EPSILON, bs)
                    add_edge(be, EPSILON, e)
                elif node.min_rep == 1 and node.max_rep is None:  # +
                    add_edge(s, EPSILON, bs)
                    add_edge(be, EPSILON, bs)
                    add_edge(be, EPSILON, e)
                elif node.min_rep == 0 and node.max_rep == 1:  # ?
                    add_edge(s, EPSILON, bs)
                    add_edge(s, EPSILON, e)
                    add_edge(be, EPSILON, e)
                else:
                    raise RegexSyntaxError("Unsupported repetition bounds")
                return s, e

            raise RegexSyntaxError(f"Unsupported AST node: {node!r}")

        pat_start, pat_end = build(ast)

        if search_mode:
            # Prepend Sigma* self-loop so a single linear pass finds any substring match.
            root = new_state()
            for sym in alphabet:
                add_edge(root, sym, root)
            add_edge(root, EPSILON, pat_start)
            start_state = root
        else:
            start_state = pat_start

        frozen_transitions = {
            st: {sym: frozenset(dsts) for sym, dsts in row.items()}
            for st, row in transitions.items()
        }
        return NFA(
            states=frozenset(transitions.keys()),
            alphabet=alphabet,
            transitions=frozen_transitions,
            start_state=start_state,
            accepting_states=frozenset({pat_end}),
        )

    def compile(
        self,
        pattern: str,
        ignore_case: bool = True,
        search_mode: bool = True,
        minimize: bool = True,
    ) -> DFA:
        nfa = self.compile_to_nfa(pattern, ignore_case=ignore_case, search_mode=search_mode)
        dfa = nfa.to_dfa()
        return minimize_dfa(dfa) if minimize else dfa

    @staticmethod
    def search(dfa: DFA, text: str) -> bool:
        """Linear-time substring match using a search-mode compiled DFA."""
        state = dfa.start_state
        if state in dfa.accepting_states:
            return True
        alphabet = dfa.alphabet
        transitions = dfa.transitions
        accepting = dfa.accepting_states
        for ch in text:
            sym = ch if ch in alphabet else OTHER
            state = transitions[state][sym]
            if state in accepting:
                return True
        return False

    @staticmethod
    def fullmatch(dfa: DFA, text: str) -> bool:
        """Linear-time full-string match using an exact-mode compiled DFA."""
        alphabet = dfa.alphabet
        res = dfa.run(ch if ch in alphabet else OTHER for ch in text)
        return res.accepted
