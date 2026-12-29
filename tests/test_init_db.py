import pytest

import init_db


def test_printed_url_hides_the_password():
    shown = init_db.masked("postgresql+asyncpg://auth:s3cretpw@db:5432/auth")
    assert "s3cretpw" not in shown
    assert "db:5432/auth" in shown


@pytest.mark.asyncio
async def test_failure_exits_non_zero(monkeypatch):
    async def boom():
        raise RuntimeError("no database")

    monkeypatch.setattr(init_db, "create_database_if_not_exists", boom)
    with pytest.raises(SystemExit) as exc:
        await init_db.main()
    assert exc.value.code == 1
