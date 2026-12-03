import re

# Specific database error signatures only.
# Generic mentions of SQL are intentionally excluded.
DATABASE_ERROR_PATTERNS = (
    ("MySQL", re.compile(
        r"SQL syntax.*MySQL|mysql_fetch_|mysqli?_error|"
        r"Warning:\s*mysql_", re.I
    )),
    ("PostgreSQL", re.compile(
        r"PostgreSQL.*ERROR|pg_query\(\)|"
        r"pg_exec\(\)|Npgsql\.", re.I
    )),
    ("SQLite", re.compile(
        r"SQLite/JDBCDriver|sqlite3\.OperationalError|"
        r"SQLITE_ERROR", re.I
    )),
    ("Microsoft SQL Server", re.compile(
        r"Unclosed quotation mark after the character string|"
        r"Microsoft SQL Server|SQL Server Native Client", re.I
    )),
    ("Oracle", re.compile(r"ORA-\d{5}", re.I)),
)


def detect_sql_error_signatures(body):
    """Return database labels, never the matched response text."""
    if not isinstance(body, str) or not body:
        return []

    matches = []
    for database, pattern in DATABASE_ERROR_PATTERNS:
        if pattern.search(body) and database not in matches:
            matches.append(database)

    return matches
