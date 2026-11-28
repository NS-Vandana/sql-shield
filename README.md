# SQL-Shield

Deterministic AST SQL guardrail & CI gate for Text-to-SQL and BI AI agents.

## Why It Exists
AI agents connected to PostgreSQL, MySQL, or Snowflake frequently hallucinate destructive mutations (DROP, UPDATE), expose restricted PII columns (email, salary, emirates_id), or run unbounded SELECT * table scans. sql-shield parses the full SQL Abstract Syntax Tree via sqlglot before execution and enforces strict JSON governance rules.

## Quickstart

    pip install sqlglot

    # Fails on PII exposure, SELECT *, and missing LIMIT (Exit Code 1)
    python sql_shield.py demo_queries/unsafe_agent_query.sql

    # Passes governance gate (Score: 100/100, Exit Code 0)
    python sql_shield.py demo_queries/safe_agent_query.sql
