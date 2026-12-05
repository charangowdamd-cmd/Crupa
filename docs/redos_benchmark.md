# ReDoS scaling demonstration

| Input characters | Python `re` (seconds) | CRUPA automata (seconds) |
|---:|---:|---:|
| 8 | 0.000108 | 0.000003 |
| 12 | 0.000168 | 0.000007 |
| 16 | 0.000563 | 0.000005 |
| 20 | 0.003300 | 0.000006 |
| 24 | 0.022507 | 0.000006 |
| 28 | 0.153110 | 0.000006 |

Python `re` is executed in a subprocess with a two-second timeout. Times are machine-specific; this is a demonstration, not a universal benchmark claim.
