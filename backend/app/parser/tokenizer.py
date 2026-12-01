"""Log-line tokenizer mapping events to Sigma = {S, F, D, I, T, N}."""

from __future__ import annotations

from urllib.parse import unquote

from app.automata import DFA, RegexCompiler

from .log_parser import LogEvent

DEFAULT_KEYWORDS: dict[str, list[str]] = {
    "D": ["access denied", "permission denied"],
    "F": ["login failed", "authentication failed", "invalid password"],
    "S": ["login successful", "login succeeded", "authentication succeeded"],
}

DEFAULT_HTTP_STATUS_MAP: dict[int, str] = {
    401: "F",
    403: "D",
}

R5_PATTERN = r"(union\s+select|or\s+1=1|'--|drop\s+table)"
R6_PATTERN = r"(\.\./|\.\.\\|%2e%2e%2f)"


class Tokenizer:
    """Convert a LogEvent into a single symbol in Sigma with precedence I > T > D > F > S > N."""

    def __init__(
        self,
        keywords: dict[str, list[str]] | None = None,
        http_status_map: dict[int, str] | None = None,
    ) -> None:
        self.keywords: dict[str, list[str]] = {
            sym: [kw.lower() for kw in kws]
            for sym, kws in (keywords or DEFAULT_KEYWORDS).items()
        }
        self.http_status_map: dict[int, str] = dict(
            DEFAULT_HTTP_STATUS_MAP if http_status_map is None else http_status_map
        )
        compiler = RegexCompiler()
        # Fixed built-in matchers for I (R5) and T (R6), independent of rule enabled flags.
        self._sqli_dfa: DFA = compiler.compile(R5_PATTERN, ignore_case=True, search_mode=True)
        self._traversal_dfa: DFA = compiler.compile(R6_PATTERN, ignore_case=True, search_mode=True)
        self._compiler = compiler

    def tokenize(self, event: LogEvent) -> str:
        """Return exactly one symbol in {I, T, D, F, S, N} for `event`."""
        raw = event.raw
        decoded = unquote(raw)
        candidates = (raw, decoded) if decoded != raw else (raw,)

        if any(self._compiler.search(self._sqli_dfa, text) for text in candidates):
            return "I"
        if any(self._compiler.search(self._traversal_dfa, text) for text in candidates):
            return "T"

        status_sym = (
            self.http_status_map.get(event.status_code)
            if event.status_code is not None
            else None
        )
        lower_candidates = tuple(text.lower() for text in candidates)

        for sym in ("D", "F", "S"):
            if status_sym == sym:
                return sym
            for kw in self.keywords.get(sym, ()):
                if any(kw in text for text in lower_candidates):
                    return sym

        return "N"
