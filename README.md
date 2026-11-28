# 🛡️ SQL-Shield

**Deterministic AST SQL guardrail and CI/CD gate for Text-to-SQL, BI, and autonomous data agents.**

## Why It Exists
When AI agents generate SQL against production data warehouses (PostgreSQL, MySQL, Snowflake), prompt instructions alone cannot guarantee safety. Agents frequently hallucinate destructive mutations (`DROP`, `UPDATE`), expose restricted PII columns (`email`, `salary`, `emirates_id`), or trigger unbounded `SELECT *` table scans.

`sql-shield` parses the full SQL Abstract Syntax Tree (AST) using `sqlglot` prior to execution and deterministically enforces JSON governance policies with a `0–100` Safety Score and CI exit codes (`0` pass / `1` fail).

## Core Guardrails
- **Strict Read-Only Enforcement:** Blocks `INSERT`, `UPDATE`, `DELETE`, `DROP`, `ALTER`, `TRUNCATE`, and multi-statement stacked queries.
- **AST-Level PII Column Blocking:** Detects and blocks restricted columns (`email`, `salary`, `emirates_id`, `ssn`, `passport_number`, etc.) anywhere in `SELECT`, `WHERE`, `JOIN`, or `GROUP BY` clauses.
- **Unbounded Query Prevention:** Blocks `SELECT *` projections and enforces mandatory `LIMIT <= max_limit` caps.
- **Table Access Control:** Denies queries touching system catalogs or sensitive credential tables.
- **Agent-Ready (`SKILL.md`):** Includes a drop-in `SKILL.md` manifest for Claude Code, Cursor, and agent workflows.

## Quickstart
```bash
pip install sqlglot

# Audit an unsafe agent-generated query (Fails with Score 0/100, Exit Code 1)
python sql_shield.py demo_queries/unsafe_agent_query.sql --policy policy.json

# Audit a compliant query (Passes with Score 100/100, Exit Code 0)
python sql_shield.py demo_queries/safe_agent_query.sql --policy policy.json
