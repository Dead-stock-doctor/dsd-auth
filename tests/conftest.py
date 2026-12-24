"""Accounts are kept in a throwaway SQLite file, or in TEST_DATABASE_URL, whose auth.account table is emptied."""
import os
import tempfile
from pathlib import Path

_file = Path(tempfile.mkdtemp(prefix="dsd-auth-"), "auth.db")
os.environ["DATABASE_URL"] = os.environ.get("TEST_DATABASE_URL") or f"sqlite+aiosqlite:///{_file.as_posix()}"
