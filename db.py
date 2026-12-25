"""Database layer (SQLAlchemy 2).

PostgreSQL in production, SQLite for local runs and most tests. The URL comes from DATABASE_URL;
Render-style `postgres://` URLs are accepted. Tables are created on first use, so a process that
never touches the database creates nothing. Only the opt-in history stores submitted code.
"""

import contextlib
import datetime
import json
import os
import threading

from sqlalchemy import DateTime, ForeignKey, Integer, String, Text, create_engine, delete, event, func, select
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, sessionmaker
from sqlalchemy.pool import StaticPool

DEFAULT_URL = "sqlite:///instance/app.db"


def utcnow():
    return datetime.datetime.now(datetime.timezone.utc)


def normalize_url(url):
    """Accept the shorter URL forms hosting providers hand out."""
    if url.startswith("postgres://"):
        url = "postgresql://" + url[len("postgres://"):]
    if url.startswith("postgresql://"):
        url = "postgresql+psycopg2://" + url[len("postgresql://"):]
    return url


class Base(DeclarativeBase):
    pass


class User(Base):
    __tablename__ = "users"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    email: Mapped[str] = mapped_column(String(254), unique=True, index=True)
    password_hash: Mapped[str] = mapped_column(String(255))
    created_at: Mapped[datetime.datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class Analysis(Base):
    """One saved analysis. `code` is stored only because the user asked to save it."""

    __tablename__ = "analyses"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    created_at: Mapped[datetime.datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    language: Mapped[str] = mapped_column(String(20))
    quality: Mapped[int] = mapped_column(Integer, default=0)
    health: Mapped[int | None] = mapped_column(Integer, nullable=True)
    high: Mapped[int] = mapped_column(Integer, default=0)
    medium: Mapped[int] = mapped_column(Integer, default=0)
    low: Mapped[int] = mapped_column(Integer, default=0)
    verdict: Mapped[str] = mapped_column(String(30), default="N/A")
    findings: Mapped[str] = mapped_column(Text, default="[]")
    code: Mapped[str] = mapped_column(Text)


def _iso(moment):
    if moment.tzinfo is not None:
        moment = moment.astimezone(datetime.timezone.utc)
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def summary_of(row):
    return {
        "id": row.id, "created_at": _iso(row.created_at), "language": row.language,
        "quality": row.quality, "health": row.health, "high": row.high, "medium": row.medium,
        "low": row.low, "total": row.high + row.medium + row.low, "verdict": row.verdict,
    }


class Database:
    def __init__(self, url=None):
        self.url = normalize_url(url or os.environ.get("DATABASE_URL") or DEFAULT_URL)
        self._engine = None
        self._factory = None
        self._lock = threading.Lock()

    def _start(self):
        with self._lock:
            if self._engine is not None:
                return
            kwargs = {"pool_pre_ping": True}
            if self.url.startswith("sqlite"):
                if self.url in ("sqlite://", "sqlite:///:memory:"):
                    kwargs.update(poolclass=StaticPool, connect_args={"check_same_thread": False})
                else:
                    path = self.url.split("///", 1)[-1]
                    folder = os.path.dirname(path)
                    if folder:
                        os.makedirs(folder, exist_ok=True)
                    kwargs["connect_args"] = {"check_same_thread": False}
            engine = create_engine(self.url, **kwargs)
            if self.url.startswith("sqlite"):
                @event.listens_for(engine, "connect")
                def _foreign_keys_on(dbapi_connection, _record):  # SQLite ignores foreign keys unless asked
                    dbapi_connection.execute("PRAGMA foreign_keys=ON")
            Base.metadata.create_all(engine)
            self._factory = sessionmaker(engine, expire_on_commit=False)
            self._engine = engine

    @property
    def engine(self):
        self._start()
        return self._engine

    @contextlib.contextmanager
    def session(self):
        self._start()
        session = self._factory()
        try:
            yield session
            session.commit()
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    def reset(self):
        """Drop and recreate every table (tests only)."""
        self._start()
        Base.metadata.drop_all(self._engine)
        Base.metadata.create_all(self._engine)

    # ---- users
    def create_user(self, email, password_hash):
        with self.session() as s:
            user = User(email=email, password_hash=password_hash)
            s.add(user)
            s.flush()
            return user.id

    def user_by_email(self, email):
        with self.session() as s:
            return s.scalar(select(User).where(User.email == email))

    def user_by_id(self, user_id):
        with self.session() as s:
            return s.get(User, user_id)

    def delete_user(self, user_id):
        """Remove the user and, through the foreign key cascade, every saved analysis."""
        with self.session() as s:
            s.execute(delete(Analysis).where(Analysis.user_id == user_id))   # explicit, in case a database ignores cascades
            return s.execute(delete(User).where(User.id == user_id)).rowcount > 0

    # ---- history
    def save_analysis(self, user_id, language, code, result):
        summary = result["bug_summary"]
        row = Analysis(
            user_id=user_id, language=language, code=code,
            quality=result["complexity"]["quality_score"], health=result.get("health_score"),
            high=summary["high"], medium=summary["medium"], low=summary["low"],
            verdict=result["classification"]["verdict"],
            findings=json.dumps(result["bugs"], separators=(",", ":")),
        )
        with self.session() as s:
            s.add(row)
            s.flush()
            return row.id

    def list_analyses(self, user_id, limit=50, offset=0):
        with self.session() as s:
            rows = s.scalars(select(Analysis).where(Analysis.user_id == user_id)
                             .order_by(Analysis.created_at.desc(), Analysis.id.desc()).limit(limit).offset(offset)).all()
            total = s.scalar(select(func.count()).select_from(Analysis).where(Analysis.user_id == user_id))
            return [summary_of(r) for r in rows], total

    def get_analysis(self, user_id, analysis_id):
        """Only returns a row that belongs to `user_id`."""
        with self.session() as s:
            row = s.scalar(select(Analysis).where(Analysis.id == analysis_id, Analysis.user_id == user_id))
            if row is None:
                return None
            data = summary_of(row)
            data["code"] = row.code
            data["findings"] = json.loads(row.findings)
            return data

    def delete_analysis(self, user_id, analysis_id):
        with self.session() as s:
            result = s.execute(delete(Analysis).where(Analysis.id == analysis_id, Analysis.user_id == user_id))
            return result.rowcount > 0
