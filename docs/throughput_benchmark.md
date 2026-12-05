# Parser and pipeline throughput

| Lines | Stage | Events | Lines/s | Peak Python memory (MiB) |
|---:|---|---:|---:|---:|
| 10,000 | parser:access | 10,000 | 30,640 | 0.002 |
| 10,000 | parser:auth | 10,000 | 34,062 | 0.002 |
| 10,000 | parser:json | 10,000 | 32,653 | 0.002 |
| 10,000 | parser:legacy | 10,000 | 43,538 | 0.001 |
| 10,000 | parser:syslog | 10,000 | 112,300 | 0.003 |
| 10,000 | full-pipeline | 10,000 | 643 | 5.755 |

Generated nginx records are deterministic. Peak memory uses Python `tracemalloc`; it excludes interpreter/native allocations. Results vary by hardware and runtime.
