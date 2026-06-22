from sqlalchemy import Engine, create_engine
from sqlalchemy.orm import Session, sessionmaker

from app.storage.schema import Base


def build_engine(url: str) -> Engine:
    kwargs: dict[str, bool] = {}
    if url.startswith("sqlite"):
        kwargs["check_same_thread"] = False
    engine = create_engine(url, connect_args=kwargs)
    Base.metadata.create_all(engine)
    return engine


def make_session_factory(engine: Engine) -> sessionmaker[Session]:
    return sessionmaker(bind=engine, autocommit=False, autoflush=False)
