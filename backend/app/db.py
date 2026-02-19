import os

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker, DeclarativeBase


# Read the database connection string from an environment variable.
# If DATABASE_URL is not set, fall back to a default that matches the docker-compose setup:
#   - user: appuser
#   - password: apppass
#   - host: db (service name in Docker network)
#   - port: 5432
#   - database: appdb
DATABASE_URL = os.getenv(
    "DATABASE_URL",
    "postgresql+psycopg2://appuser:apppass@db:5432/appdb"
)

# Create the SQLAlchemy Engine (the core DB connection factory).
# pool_pre_ping=True helps avoid "stale connection" errors by testing connections
# before using them (useful with Docker / DB restarts / idle timeouts).
engine = create_engine(DATABASE_URL, pool_pre_ping=True)

# Create a configured "Session" class (SessionLocal).
# - autoflush=False: changes aren't automatically flushed to DB before queries
#   (you call commit()/flush() explicitly).
# - autocommit=False: you control transaction boundaries manually (recommended).
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False)


# Base class for ORM models (tables).
# You will define models like:
#   class User(Base):
#       __tablename__ = "users"
#       ...
class Base(DeclarativeBase):
    pass


def get_db():
    """
    FastAPI dependency that provides a database session per request.

    Usage in a route:
        from fastapi import Depends
        from sqlalchemy.orm import Session

        @app.get("/items")
        def read_items(db: Session = Depends(get_db)):
            ...

    The session is always closed after the request finishes (even on errors).
    """
    db = SessionLocal()  # open a new DB session
    try:
        yield db          # provide it to the request handler
    finally:
        db.close()        # ensure the session is closed / connection returned to pool

