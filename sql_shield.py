import argparse
import json
import sys
from pathlib import Path
import sqlglot
from sqlglot import exp


def load_policy(policy_path: Path) -> dict:
    with policy_path.open("r", encoding="utf-8-sig") as f:
        return json.load(f)


def audit_query(sql_text: str, policy: dict) -> tuple[int, list[str]]:
    violations: list[str] = []
    score = 100
    dialect = policy.get("dialect", "postgres")

    try:
        statements = sqlglot.parse(sql_text, read=dialect)
    except Exception as exc:
        return 0, [f"[SYNTAX_ERROR] Failed to parse SQL AST: {exc}"]

    if not statements or all(stmt is None for stmt in statements):
        return 0, ["[EMPTY_QUERY] No executable SQL statements found."]

    if len([s for s in statements if s is not None]) > 1:
        violations.append("[MULTI_STATEMENT] Stacked queries are blocked to prevent injection.")
        score -= 40

    blocked_tables = {t.lower() for t in policy.get("blocked_tables", [])}
    pii_columns = {c.lower() for c in policy.get("pii_columns", [])}
    max_limit = policy.get("max_limit", 1000)

    for stmt in statements:
        if stmt is None:
            continue

        if policy.get("allow_only_select", True) and not isinstance(stmt, exp.Select):
            violations.append(
                f"[MUTATION_BLOCKED] Statement type '{stmt.key.upper()}' is forbidden. Only SELECT is allowed."
            )
            score -= 50

        if policy.get("block_select_star", True):
            for star in stmt.find_all(exp.Star):
                violations.append("[UNBOUNDED_PROJECTION] 'SELECT *' is blocked; specify explicit columns.")
                score -= 20
                break

        for table in stmt.find_all(exp.Table):
            t_name = table.name.lower()
            if t_name in blocked_tables:
                violations.append(f"[RESTRICTED_TABLE] Access to table '{table.name}' is denied.")
                score -= 40

        for col in stmt.find_all(exp.Column):
            c_name = col.name.lower()
            if c_name in pii_columns:
                violations.append(f"[PII_EXPOSURE] Sensitive column '{col.name}' is restricted by policy.")
                score -= 35

        if isinstance(stmt, exp.Select) and policy.get("require_limit", True):
            limit_node = stmt.args.get("limit")
            if limit_node is None:
                violations.append(f"[MISSING_LIMIT] Query must specify a LIMIT <= {max_limit}.")
                score -= 15
            else:
                try:
                    limit_val = int(limit_node.expression.name)
                    if limit_val > max_limit:
                        violations.append(
                            f"[LIMIT_EXCEEDED] LIMIT {limit_val} exceeds policy max_limit ({max_limit})."
                        )
                        score -= 15
                except Exception:
                    violations.append("[INVALID_LIMIT] Dynamic or non-integer LIMIT is not permitted.")
                    score -= 15

    return max(0, score), violations


def main() -> int:
    parser = argparse.ArgumentParser(description="Deterministic SQL AST Guardrail for AI Agents")
    parser.add_argument("target", help="Path to a .sql file or directory of .sql files")
    parser.add_argument("--policy", default="policy.json", help="Path to policy.json")
    args = parser.parse_args()

    policy_path = Path(args.policy)
    if not policy_path.exists():
        print(f"ERROR: Policy file not found at {policy_path}")
        return 1

    policy = load_policy(policy_path)
    target_path = Path(args.target)
    sql_files = [target_path] if target_path.is_file() else sorted(target_path.rglob("*.sql"))

    if not sql_files:
        print(f"ERROR: No .sql files found at {target_path}")
        return 1

    overall_passed = True
    for sql_file in sql_files:
        sql_text = sql_file.read_text(encoding="utf-8-sig")
        score, violations = audit_query(sql_text, policy)
        status = "PASS" if not violations else "FAIL"
        print(f"\n=== SQL-SHIELD AUDIT: {sql_file} ===")
        print(f"Status: {status} | Safety Score: {score}/100")
        if violations:
            overall_passed = False
            for v in violations:
                print(f"  - {v}")
        else:
            print("  - All AST governance checks passed.")

    return 0 if overall_passed else 1


if __name__ == "__main__":
    sys.exit(main())
