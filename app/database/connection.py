"""Database connection manager and session lifecycle."""
from pathlib import Path
from typing import Generator
from sqlalchemy import create_engine, event
from sqlalchemy.orm import declarative_base, sessionmaker, Session

from app.database.models import Base

_engines: dict = {}
_session_factories: dict = {}


def get_engine(database_url: str = "sqlite:///data/rdrs.db"):
    if database_url not in _engines:
        if database_url.startswith("sqlite:///"):
            db_path = database_url.replace("sqlite:///", "")
            Path(db_path).parent.mkdir(parents=True, exist_ok=True)
            eng = create_engine(
                database_url,
                connect_args={"check_same_thread": False, "timeout": 30},
                echo=False,
            )

            @event.listens_for(eng, "connect")
            def set_sqlite_pragma(dbapi_connection, connection_record):
                cursor = dbapi_connection.cursor()
                cursor.execute("PRAGMA journal_mode=WAL")
                cursor.execute("PRAGMA synchronous=NORMAL")
                cursor.close()

            _engines[database_url] = eng
        else:
            _engines[database_url] = create_engine(database_url, echo=False)
    return _engines[database_url]


def get_session_factory(database_url: str = "sqlite:///data/rdrs.db") -> sessionmaker:
    if database_url not in _session_factories:
        engine = get_engine(database_url)
        _session_factories[database_url] = sessionmaker(
            autocommit=False, autoflush=False, bind=engine
        )
    return _session_factories[database_url]


def init_db(database_url: str = "sqlite:///data/rdrs.db") -> None:
    """Initialize database tables."""
    engine = get_engine(database_url)
    Base.metadata.create_all(bind=engine)


def get_db(database_url: str = "sqlite:///data/rdrs.db") -> Generator[Session, None, None]:
    """Dependency for API sessions."""
    session_factory = get_session_factory(database_url)
    session = session_factory()
    try:
        yield session
    finally:
        session.close()
