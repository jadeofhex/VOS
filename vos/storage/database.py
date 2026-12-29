"""Database connection and session management."""

from contextlib import contextmanager
from pathlib import Path
from typing import Generator

from sqlalchemy import create_engine, event
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, sessionmaker

from vos.config.loader import get_config


class Database:
    """Database manager for VOS persistence layer."""

    def __init__(self, database_url: str | None = None):
        if database_url is None:
            config = get_config()
            database_url = config.get("database.url", "sqlite:///~/.vos/vos.db")

        # Expand user path
        database_url = database_url.replace("~", str(Path.home()))

        self.engine = create_engine(
            database_url,
            echo=False,
            future=True,
        )

        # Enable foreign keys for SQLite
        if database_url.startswith("sqlite"):
            @event.listens_for(self.engine, "connect")
            def set_sqlite_pragma(dbapi_conn, connection_record):
                cursor = dbapi_conn.cursor()
                cursor.execute("PRAGMA foreign_keys=ON")
                cursor.close()

        self.SessionLocal = sessionmaker(
            bind=self.engine,
            autocommit=False,
            autoflush=False,
            expire_on_commit=False,
        )

    def create_tables(self) -> None:
        """Create all database tables."""
        from vos.storage.models import Base
        Base.metadata.create_all(bind=self.engine)

    def drop_tables(self) -> None:
        """Drop all database tables (use with caution)."""
        from vos.storage.models import Base
        Base.metadata.drop_all(bind=self.engine)

    @contextmanager
    def session(self) -> Generator[Session, None, None]:
        """Provide a transactional scope around a series of operations."""
        db = self.SessionLocal()
        try:
            yield db
            db.commit()
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def get_session(self) -> Session:
        """Get a new database session."""
        return self.SessionLocal()


# Global database instance
_db: Database | None = None


def get_db(database_url: str | None = None) -> Database:
    """Get or create the global database instance."""
    global _db
    if _db is None or database_url is not None:
        _db = Database(database_url)
    return _db