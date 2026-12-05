# CLI reference

```text
clpd scan <file> [--format auto|legacy|access|auth|syslog|json] [--rules PATH] [--json] [--store]
clpd tail <file|-> [--format FORMAT] [--rules PATH] [--store] [--config clpd.yaml]
clpd rules list
clpd rules validate <file-or-directory>
clpd rules lint [--rules PATH] [--samples-dir tests/data]
clpd export-blocklist [--min-severity Low|Medium|High|Critical] [--rules IDS] [--since ISO] [--until ISO] [--format plain|nginx|iptables|nftables|fail2ban]
clpd serve
```

`tail` follows append, rotation, and truncation; `tail -` reads and emits from stdin. `--store` writes results into SQLite in bounded chunks. Firewall formats are printed for human review only and never executed. `--webhook`, `--jsonl-file`, and config-based Slack/Discord/Telegram sinks send alerts. Secret values come from environment variables (`CRUPA_SLACK_WEBHOOK`, `CRUPA_DISCORD_WEBHOOK`, `CRUPA_TELEGRAM_BOT_TOKEN`, `CRUPA_TELEGRAM_CHAT_ID`). `--geoip-database` or `geoip_database` in config enables optional local MaxMind city enrichment.
