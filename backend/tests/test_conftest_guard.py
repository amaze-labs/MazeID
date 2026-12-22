import pytest

from tests.conftest import assert_throwaway_db


@pytest.mark.parametrize(
    "url",
    [
        "postgresql+asyncpg://wifi:wifi@localhost:55439/postgres",
        "postgresql+asyncpg://wifi:wifi@127.0.0.1:55439/postgres",
        "postgresql+asyncpg://wifi:wifi@db.internal:5432/wifi_test",
    ],
)
def test_guard_allows_throwaway_dbs(url):
    assert_throwaway_db(url)


@pytest.mark.parametrize(
    "url",
    [
        "postgresql+asyncpg://wifi:wifi@localhost:5432/wifi",
        "postgresql+asyncpg://wifi:wifi@mazeid-db.svc:55439/wifi",
        "postgresql+asyncpg://wifi:wifi@10.0.0.5:5432/postgres",
    ],
)
def test_guard_refuses_other_dbs(url):
    with pytest.raises(RuntimeError, match="refusing to drop_all"):
        assert_throwaway_db(url)
