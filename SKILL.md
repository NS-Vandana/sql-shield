---
name: sql-shield
description: Deterministic AST SQL guardrail that validates AI-generated SQL queries against read-only, PII column, restricted table, and LIMIT governance policies before database execution.
---

# SQL-Shield Deterministic AST Guardrail

Use this skill whenever an AI agent generates SQL for analytics, BI dashboards, or database queries before executing it against any database.

## Execution Workflow
1. Write the candidate SQL query to a temporary file (e.g., candidate.sql).
2. Run the deterministic AST auditor:

    python sql_shield.py candidate.sql --policy policy.json

3. Inspect the exit code and output:
   - Exit Code 0 (Safety Score: 100/100): Safe to execute.
   - Exit Code 1 (FAIL): Do NOT execute the query. Rewrite the SQL to remove SELECT *, remove restricted PII columns (email, salary, emirates_id, etc.), ensure read-only SELECT, and add an explicit LIMIT <= 1000, then re-run sql_shield.py.
