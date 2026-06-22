"""Database engine and session factory (Layer ④).

Default: SQLite at ./osint_agent.db.
Pass a custom engine URL to make_engine() for tests (use sqlite:///:memory:).
SQLite → PostgreSQL: change the URL and remove connect_args; callers unchanged.
"""

from contextlib import contextmanager
from typing import Generator

from sqlalchemy import create_engine, Engine
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

DEFAULT_URL = "sqlite:///./osint_agent.db"


class Base(DeclarativeBase):
    pass


def make_engine(url: str = DEFAULT_URL) -> Engine:
    kwargs = {"check_same_thread": False} if url.startswith("sqlite") else {}
    return create_engine(url, connect_args=kwargs)


def create_tables(engine: Engine) -> None:
    Base.metadata.create_all(engine)


@contextmanager
def get_session(engine: Engine) -> Generator[Session, None, None]:
    factory = sessionmaker(bind=engine)
    session = factory()
    try:
        yield session
        session.commit()
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()
