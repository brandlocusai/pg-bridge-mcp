"""Shape checks for stored connection strings (app/db/dsn.py)."""

import pytest

from app.db.dsn import dsn_digest, is_postgres_dsn


@pytest.mark.unit
@pytest.mark.parametrize(
    "dsn",
    [
        "postgresql://user:pass@localhost:5432/testdb",
        "postgres://user:pass@localhost/testdb",
        "postgresql://ep-cool-db.us-east-1.aws.neon.tech/main?sslmode=require",
        "POSTGRESQL://user@host/db",
        "postgresql://user:p%40ssw0rd@host:5432/db",
        "postgresql://user:pass@[::1]:5432/db",
        "postgresql://localhost",
    ],
)
def test_accepts_real_connection_uris(dsn: str) -> None:
    assert is_postgres_dsn(dsn)


@pytest.mark.unit
@pytest.mark.parametrize(
    "value",
    [
        "",
        "   ",
        # What a browser password autofill writes into the DSN field.
        "Postgre@123456",
        # A masked placeholder echoed back by a form.
        "••••••••••••••",
        "(unparseable connection string)",
        # libpq keyword/value form: valid for psql, not for asyncpg's URI parser.
        "host=localhost port=5432 dbname=test",
        "mysql://user:pass@localhost:3306/db",
        "postgresql://",
        "postgresql:///db",
        "postgresql://user:pass@",
        "postgresql://user:pass@host name/db",
        "postgresql://host:notaport/db",
    ],
)
def test_rejects_values_that_cannot_connect(value: str) -> None:
    assert not is_postgres_dsn(value)


@pytest.mark.unit
def test_rejects_non_strings() -> None:
    assert not is_postgres_dsn(None)
    assert not is_postgres_dsn(12345)


@pytest.mark.unit
def test_digest_is_stable_and_discriminating() -> None:
    a = "postgresql://user:pass@localhost:5432/testdb"
    b = "postgresql://user:rotated@localhost:5432/testdb"

    assert dsn_digest(a) == dsn_digest(a)
    assert dsn_digest(a) != dsn_digest(b)


@pytest.mark.unit
def test_digest_never_exposes_the_dsn() -> None:
    dsn = "postgresql://user:sup3rs3cret@localhost:5432/testdb"
    digest = dsn_digest(dsn)

    assert "sup3rs3cret" not in digest
    assert len(digest) == 16
