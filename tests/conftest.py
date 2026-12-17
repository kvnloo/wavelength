import pytest

from wavelength import demo
from wavelength.db import connect, init_db


@pytest.fixture()
def db_path(tmp_path):
    path = tmp_path / "wavelength.db"
    init_db(path)
    return path


@pytest.fixture()
def conn(db_path):
    c = connect(db_path)
    yield c
    c.close()


@pytest.fixture()
def seeded(conn):
    demo.seed_demo(conn)
    return conn
