# Detection Limitations & Evasion Analysis

This document records the held-out robustness evaluation against `sample_logs/evasion_dataset.json` (41 lines: baseline true positives, benign lines, and evasion variants).

## Observed Summary (`docs/evasion_results.json`)

- **Lines triggering alerts:** **10** (`R5` on lines 1, 13, 20; `R6` on lines 2, 7, 15, 17, 19; `R1` on line 5; `R2` on line 41).
  - Note: Lines 7 and 17 (`%252e%252e%252f`) were still caught because one `unquote()` pass turned `%252e%252e%252f` into `%2e%2e%2f`, which R6 matches literally; line 13 (`%09`) decoded to `\t` (`\s+`); line 15 (`....//`) still contains `../` as a substring.
- **Benign lines (silent as expected):** 3 (lines 36–38).
- **Missed evasion lines:** Lines 6, 8, 9, 10, 11, 12, 14, 16, 18, 21, 22, 23, 24, 25–29, 30–32, 33–35 (note lines 3–4 and 39–40 are the first two events of the 3-event R1/R2 streaks that fired on lines 5 and 41).

## Why Each Missed Evasion Bypasses v1 & What Would Catch It

| Evasion Category | Line(s) | Why v1 Misses It | Normalisation / Rule Change Needed |
| --- | --- | --- | --- |
| **Double percent-encoding** (`%2520`, `..%252f`) | 6, 8 | `Tokenizer` and `PerIPDetector` perform only a **single** `urllib.parse.unquote(raw)`. After one pass, `%2520` becomes `%20` and `..%252f` becomes `..%2f`, neither matching `\s+` or `../`. | Iterative URL-decoding until a fixed point (capped at e.g. 3 passes to prevent decoding loops). |
| **SQL keywords split by inline comments** (`UN/**/ION`, `UNION/*bypass*/SELECT`, `DROP/*x*/TABLE`, `OR/**/1=1`) | 9, 10, 11, 12 | R5's DFA expects contiguous letters (`union`, `select`, `drop`) separated by `\s+`. `/*...*/` breaks the token. | Pre-strip SQL inline comments `/*...*/` (replace with space) before matching. |
| **Plus-as-space encoding** (`1+UNION+SELECT`) | 14 | `unquote()` leaves `+` unchanged (`unquote_plus()` converts `+` to space). | Use `unquote_plus` on query-string segments. |
| **Path-parameter traversal** (`..;/..;/`) | 16 | R6 matches `\.\./`, `\.\.\\`, and `%2e%2e%2f`, not Tomcat-style `..;/`. | Strip `;...` path parameters or canonicalise paths before R6. |
| **Overlong UTF-8 slash** (`..%c0%af`) | 18 | Single `unquote()` produces invalid UTF-8 `\xc0\xaf` rather than `/`. | Raw-byte / surrogate-aware normalisation or explicit `%c0%af` signature. |
| **Alternative SQLi tautologies & encodings** (`OR 2=2`, hex `0x554e...`, `CHAR(...)`, `#`) | 21, 22, 23, 24 | R5 only models 4 signatures (`union\s+select`, `or\s+1=1`, `'--`, `drop\s+table`). | Expand signature catalog or use a SQL lexer/AST parser for general expressions. |
| **Low-and-slow brute force** (`F, N, F, N, F`) | 25–29 | R1 recognises $\Sigma^* F^3$ (strictly consecutive `F`s). Interleaved `N` resets R1 to `q0`. | Sliding-window counter (`k` failures in `N` events or `T` seconds) as a post-processing extension. |
| **Distributed brute force across IPs** (`10.10.3.1..3`) | 30–32 | `PerIPDetector` isolates automaton state per `source_ip`, so 1 `F` per IP never reaches `k=3`. | Global or subnet-aggregated failure counter outside per-IP automata. |
| **Unmapped keyword synonyms** (`Bad credentials`) | 33–35 | `Tokenizer` only maps configured keywords (`login failed`, `authentication failed`, `invalid password`). | Add synonym phrases to `DEFAULT_KEYWORDS["F"]`. |
