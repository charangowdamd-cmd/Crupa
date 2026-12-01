# Cybersecurity Log Pattern Detector — Automata Design & Theory of Computation Report

## 1. Input Alphabet and Tokenizer Precedence

Every parsed log line is mapped to exactly one symbol in the finite input alphabet:

$$\Sigma = \{S, F, D, I, T, N\}$$

| Symbol | Meaning | Matching Mechanism |
| --- | --- | --- |
| `I` | SQL-injection indicator | Built-in compiled regex DFA (`R5_PATTERN`) over raw + percent-decoded line |
| `T` | Path-traversal indicator | Built-in compiled regex DFA (`R6_PATTERN`) over raw + percent-decoded line |
| `D` | Access / permission denied | Keyword map (`access denied`, `permission denied`) or HTTP `403` |
| `F` | Login failed | Keyword map (`login failed`, `authentication failed`, `invalid password`) or HTTP `401` |
| `S` | Login successful | Keyword map (`login successful`, `login succeeded`, `authentication succeeded`) |
| `N` | Normal / other event | Default fallback |

**Precedence:** `I > T > D > F > S > N`. Matching a single symbol per line keeps every sequence automaton a pure finite-state machine over $\Sigma$, while built-in `I`/`T` matchers remain active regardless of whether rules R5/R6 are enabled.

---

## 2. Formal Definitions of Detection Rules (R1–R6)

All sequence rules recognise **"ends with"** languages so that leaving an accepting state naturally re-arms the detector.

### R1 — Brute Force Login (DFA, $k = 3$ configurable)
- **5-tuple:** $Q = \{q_0, q_1, q_2, q_3\}$, $\Sigma = \{S, F, D, I, T, N\}$, $q_0 = q_0$, $F_{acc} = \{q_3\}$
- **Language:** $L(R_1) = \Sigma^* F^k$ (for $k=3$: strings ending in at least 3 consecutive `F`s)

| $\delta$ | `F` | `S, D, I, T, N` |
| --- | --- | --- |
| $q_0$ | $q_1$ | $q_0$ |
| $q_1$ | $q_2$ | $q_0$ |
| $q_2$ | $q_3$ | $q_0$ |
| **$q_3$** | $q_3$ | $q_0$ |

```mermaid
stateDiagram-v2
    [*] --> q0
    q0 --> q1 : F
    q0 --> q0 : S,D,I,T,N
    q1 --> q2 : F
    q1 --> q0 : S,D,I,T,N
    q2 --> q3 : F
    q2 --> q0 : S,D,I,T,N
    q3 --> q3 : F
    q3 --> q0 : S,D,I,T,N
```

### R2 — Repeated Access Denied (DFA, $k = 3$ configurable)
- **5-tuple:** $Q = \{q_0, q_1, q_2, q_3\}$, $\Sigma$, $q_0 = q_0$, $F_{acc} = \{q_3\}$
- **Language:** Strings containing at least $k$ `D` symbols since the last `S`.

| $\delta$ | `D` | `S` | `F, I, T, N` |
| --- | --- | --- | --- |
| $q_0$ | $q_1$ | $q_0$ | $q_0$ |
| $q_1$ | $q_2$ | $q_0$ | $q_1$ |
| $q_2$ | $q_3$ | $q_0$ | $q_2$ |
| **$q_3$** | $q_3$ | $q_0$ | $q_3$ |

```mermaid
stateDiagram-v2
    [*] --> q0
    q0 --> q1 : D
    q0 --> q0 : S,F,I,T,N
    q1 --> q2 : D
    q1 --> q0 : S
    q1 --> q1 : F,I,T,N
    q2 --> q3 : D
    q2 --> q0 : S
    q2 --> q2 : F,I,T,N
    q3 --> q3 : D,F,I,T,N
    q3 --> q0 : S
```

### R3 — Failed Login Followed by Denied/Injection (NFA)
- **5-tuple:** $Q = \{q_0, q_1, q_2\}$, $\Sigma$, $q_0 = q_0$, $F_{acc} = \{q_2\}$
- **Language:** $L(R_3) = \Sigma^* F N^* (D \mid I)$ (no outgoing transitions from $q_2$)

| $\delta$ | `F` | `N` | `D, I` | `S, T` | $\varepsilon$ |
| --- | --- | --- | --- | --- | --- |
| $q_0$ | $\{q_0, q_1\}$ | $\{q_0\}$ | $\{q_0\}$ | $\{q_0\}$ | $\emptyset$ |
| $q_1$ | $\emptyset$ | $\{q_1\}$ | $\{q_2\}$ | $\emptyset$ | $\emptyset$ |
| **$q_2$** | $\emptyset$ | $\emptyset$ | $\emptyset$ | $\emptyset$ | $\emptyset$ |

```mermaid
stateDiagram-v2
    [*] --> q0
    q0 --> q0 : Sigma
    q0 --> q1 : F
    q1 --> q1 : N
    q1 --> q2 : D,I
```

### R4 — Possible Brute-Force Compromise (DFA, $k = 3$)
- **5-tuple:** $Q = \{q_0, q_1, q_2, q_3, q_4\}$, $\Sigma$, $q_0 = q_0$, $F_{acc} = \{q_4\}$
- **Language:** $L(R_4) = \Sigma^* F^k F^* S$

| $\delta$ | `F` | `S` | `D, I, T, N` |
| --- | --- | --- | --- |
| $q_0$ | $q_1$ | $q_0$ | $q_0$ |
| $q_1$ | $q_2$ | $q_0$ | $q_0$ |
| $q_2$ | $q_3$ | $q_0$ | $q_0$ |
| $q_3$ | $q_3$ | $q_4$ | $q_0$ |
| **$q_4$** | $q_1$ | $q_0$ | $q_0$ |

```mermaid
stateDiagram-v2
    [*] --> q0
    q0 --> q1 : F
    q0 --> q0 : S,D,I,T,N
    q1 --> q2 : F
    q1 --> q0 : S,D,I,T,N
    q2 --> q3 : F
    q2 --> q0 : S,D,I,T,N
    q3 --> q3 : F
    q3 --> q4 : S
    q3 --> q0 : D,I,T,N
    q4 --> q1 : F
    q4 --> q0 : S,D,I,T,N
```

### R5 & R6 — Line-Scope Regex Rules (Thompson NFA → Subset DFA → Minimised DFA)
- **R5 (SQL Injection):** `(union\s+select|or\s+1=1|'--|drop\s+table)` (case-insensitive). Compiled DFA over explicit character classes plus `<OTHER>` for non-ASCII safety.
- **R6 (Path Traversal):** `(\.\./|\.\.\\|%2e%2e%2f)` (case-insensitive). Compiled DFA over explicit character classes plus `<OTHER>`.

```mermaid
flowchart LR
    P["Regex Pattern"] --> AST["Recursive-Descent AST"]
    AST --> TNFA["Thompson NFA (epsilon-moves + Sigma* prefix)"]
    TNFA --> SDFA["Subset-Constructed DFA"]
    SDFA --> MDFA["Hopcroft-Minimised DFA"]
```

---

## 3. Alert-Once Semantics via Trace Entry

Alert-once logic is kept **outside** the automata definitions. Given a state trace $T = [t_0, t_1, \dots, t_m]$ (where each $t_i$ is a state for a DFA or a state set for an NFA), `entered_accepting_steps(trace, F)` reports step $i \ge 1$ iff:

$$\neg\text{accepting}(t_{i-1}) \;\land\; \text{accepting}(t_i)$$

- On a 50-line `F` streak in R1, $t_3 = q_3$ enters $F_{acc}$ from $t_2 = q_2$ (1 alert), while steps $4 \dots 50$ remain in $q_3$ ($\text{accepting}(t_{i-1})$ is already true, so no duplicate alerts).
- When `N` or `S` arrives, R1 transitions $q_3 \to q_0$, leaving $F_{acc}$ and re-arming the rule.
- In R3's NFA, $q_2$ has no outgoing transitions, so on the step after $q_2$ is entered, $q_2$ drops out of the active state set while $q_0$ remains active, naturally re-arming R3.

---

## 4. Thompson Construction, Subset Construction & Minimisation (Worked Example)

Consider the pattern `a(b|c)*`:
1. **Thompson Construction:** Builds fragments for `a`, `b`, `c`, joins `b` and `c` via a union split/join with $\varepsilon$-transitions, wraps `(b|c)*` with $\varepsilon$-skip and $\varepsilon$-back-edge, and concatenates with `a`.
2. **Subset Construction (`NFA.to_dfa`):** Computes $q_0' = \varepsilon\text{-closure}(\{s_0\})$, then for each reachable subset $S$ and symbol $x \in \Sigma$, computes $\varepsilon\text{-closure}(\bigcup_{s \in S} \delta(s, x))$. Unreachable subsets are never created, and missing transitions map to the empty subset $\emptyset$ (explicit dead state), guaranteeing a total $\delta$.
3. **Hopcroft Minimisation (`minimize_dfa`):** Prunes unreachable states via BFS, partitions reachable states into $(F_{acc}, Q \setminus F_{acc})$, and iteratively splits blocks using inverse transitions until a fixed point is reached. For `a(b|c)*`, the resulting minimal DFA has 3 states: start (`q0`), accepting (`q1` on `a`, looping on `b, c`), and dead (`q2`).

---

## 5. Theoretical Limits (Pumping Lemma & Time-Window Extension)

### Non-Regularity of $L = \{F^n S^n \mid n \ge 1\}$
Assume for contradiction that $L = \{F^n S^n \mid n \ge 1\}$ is regular, with pumping length $p \ge 1$. Choose $w = F^p S^p \in L$, so $|w| = 2p \ge p$. By the Pumping Lemma, $w = xyz$ with $|xy| \le p$, $|y| \ge 1$, and $xy^i z \in L$ for all $i \ge 0$. Since $|xy| \le p$, $y$ consists solely of $k \ge 1$ `F` symbols ($y = F^k$). Pumping with $i = 2$ yields $xy^2 z = F^{p+k} S^p \notin L$ (since $p + k \neq p$), a contradiction.

Therefore, finite automata cannot count unbounded matching events. This system intentionally restricts v1 rules to **regular languages** so matching runs in $O(1)$ space per IP and $O(n)$ time.

### Why Time-Window Rules Are Post-Processing Extensions
A rule such as *"5 failed logins within 60 seconds"* requires comparing continuous/unbounded timestamps ($t_5 - t_1 \le 60\text{s}$), which cannot be encoded in a finite-state alphabet without an unbounded number of states. Consequently, any time-window check is implemented as a **post-processing extension** outside the pure DFA/NFA engine.
