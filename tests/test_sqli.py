import unittest

from webguard.sqli import detect_sql_error_signatures
from webguard.models import Finding
from webguard.validation import classify_finding


class SQLiErrorDetectionTests(unittest.TestCase):

    def test_detects_mysql_error(self):
        result = detect_sql_error_signatures(
            "You have an error in your SQL syntax; check the manual "
            "that corresponds to your MySQL server version"
        )
        self.assertEqual(result, ["MySQL"])

    def test_detects_postgresql_error(self):
        result = detect_sql_error_signatures(
            "PostgreSQL ERROR: syntax error at or near SELECT"
        )
        self.assertEqual(result, ["PostgreSQL"])

    def test_detects_sqlite_error(self):
        result = detect_sql_error_signatures(
            "sqlite3.OperationalError: near SELECT: syntax error"
        )
        self.assertEqual(result, ["SQLite"])

    def test_detects_mssql_error(self):
        result = detect_sql_error_signatures(
            "Unclosed quotation mark after the character string"
        )
        self.assertEqual(result, ["Microsoft SQL Server"])

    def test_detects_oracle_error(self):
        result = detect_sql_error_signatures(
            "ORA-00933: SQL command not properly ended"
        )
        self.assertEqual(result, ["Oracle"])

    def test_ignores_generic_sql_mention(self):
        self.assertEqual(
            detect_sql_error_signatures(
                "This application uses SQL databases."
            ),
            [],
        )

    def test_ignores_non_string_input(self):
        self.assertEqual(detect_sql_error_signatures(None), [])

    def test_finding_remains_potential(self):
        finding = Finding(
            "Database error details disclosed",
            "medium", "medium", "sqli-error-disclosure",
            "http://127.0.0.1:3000/",
            "Database error signature observed.",
            "Database fingerprints: MySQL",
            "Avoid exposing database errors.",
            "WebGuard",
        )
        self.assertEqual(classify_finding(finding)[0], "potential")


if __name__ == "__main__":
    unittest.main()
