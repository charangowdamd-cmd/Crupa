# Synthetic rule evaluation

Seed: `17` · 135 labeled events

| Rule | TP | FP | FN | Precision | Recall | False positive rate |
|---|---:|---:|---:|---:|---:|---:|
| R1 | 1 | 0 | 0 | 100.00% | 100.00% | 0.00% |
| R2 | 1 | 0 | 0 | 100.00% | 100.00% | 0.00% |
| R3 | 1 | 0 | 0 | 100.00% | 100.00% | 0.00% |
| R4 | 1 | 0 | 0 | 100.00% | 100.00% | 0.00% |
| R5 | 1 | 0 | 0 | 100.00% | 100.00% | 0.00% |
| R6 | 1 | 0 | 0 | 100.00% | 100.00% | 0.00% |
| SEQ-SSH-COMPROMISE | 1 | 0 | 0 | 100.00% | 100.00% | 0.00% |
| SSH-SPRAY-01 | 1 | 0 | 0 | 100.00% | 100.00% | 0.00% |
| SSH-ROOT-01 | 1 | 0 | 0 | 100.00% | 100.00% | 0.00% |
| SSH-INVALID-USER | 1 | 0 | 0 | 100.00% | 100.00% | 0.00% |
| SSH-KEY-CHANGE | 1 | 0 | 0 | 100.00% | 100.00% | 0.00% |
| SSH-FAILURE-01 | 1 | 0 | 0 | 100.00% | 100.00% | 0.00% |
| SEQ-LOGIN-PRIVESC | 1 | 0 | 0 | 100.00% | 100.00% | 0.00% |
| SYS-SUDO-01 | 1 | 0 | 0 | 100.00% | 100.00% | 0.00% |
| SYS-CRON-01 | 1 | 0 | 0 | 100.00% | 100.00% | 0.00% |
| SYS-ACCOUNT-01 | 1 | 0 | 0 | 100.00% | 100.00% | 0.00% |
| SYS-DOWNLOAD-EXEC | 1 | 0 | 0 | 100.00% | 100.00% | 0.00% |
| SYS-WORLD-WRITABLE | 1 | 0 | 0 | 100.00% | 100.00% | 0.00% |
| SYS-PRIVESC-01 | 1 | 0 | 0 | 100.00% | 100.00% | 0.00% |
| WEB-XSS-01 | 1 | 0 | 0 | 100.00% | 100.00% | 0.00% |
| WEB-CMD-01 | 1 | 0 | 0 | 100.00% | 100.00% | 0.00% |
| WEB-SCAN-01 | 1 | 0 | 0 | 100.00% | 100.00% | 0.00% |
| WEB-UA-01 | 1 | 0 | 0 | 100.00% | 100.00% | 0.00% |
| WEB-SHELL-01 | 1 | 0 | 0 | 100.00% | 100.00% | 0.00% |
| WEB-SENSITIVE-01 | 1 | 0 | 0 | 100.00% | 100.00% | 0.00% |
| WEB-UA-ANOMALY | 1 | 0 | 0 | 100.00% | 100.00% | 0.00% |
| WEB-AUTH-DENY | 1 | 0 | 0 | 100.00% | 100.00% | 0.00% |
| WEB-PORT-SCAN | 1 | 0 | 0 | 100.00% | 100.00% | 0.00% |
| SEQ-WEB-SCAN-ACCESS | 1 | 0 | 0 | 100.00% | 100.00% | 0.00% |

The bundled evaluation is a synthetic fixture check, not a claim of production detection accuracy. To evaluate public labeled data, provide JSON with `cases: [{lines: [raw, ...], label: 0|1, rule_id: ID}]` via `--dataset PATH`.
