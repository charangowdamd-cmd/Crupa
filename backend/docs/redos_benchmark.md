# ReDoS scaling demonstration

| Input characters | Python `re` (seconds) | CRUPA automata (seconds) |
|---:|---:|---:|
| 8 | 0.000109 | 0.000004 |
| 12 | 0.000167 | 0.000007 |
| 16 | 0.000589 | 0.000006 |
| 20 | 0.003454 | 0.000006 |
| 24 | 0.022601 | 0.000007 |
| 28 | 0.176896 | 0.000007 |

Python `re` is executed in a subprocess with a two-second timeout. Times are machine-specific; this is a demonstration, not a universal benchmark claim.
