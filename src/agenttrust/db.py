from importlib.resources import files

import psycopg
from psycopg.rows import dict_row
from psycopg_pool import ConnectionPool


def make_pool(url: str) -> ConnectionPool:
    return ConnectionPool(url, min_size=4, max_size=20, kwargs={"row_factory": dict_row}, open=True)


def connect(url: str) -> psycopg.Connection:
    return psycopg.connect(url, row_factory=dict_row)


def create_schema(conn) -> None:
    conn.execute(files("agenttrust").joinpath("schema.sql").read_text())
