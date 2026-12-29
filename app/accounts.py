"""Email and password accounts, in this service's own schema."""
import uuid
from datetime import UTC, datetime

from sqlalchemy import DateTime, Text, delete, func, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column
from sqlalchemy.schema import CreateSchema

from .settings import STAFF, Role, StaffRole, settings

SCHEMA = "auth"
FIRST_ACCOUNT_LOCK = 8001  # any number no other service locks on


class Base(DeclarativeBase):
    pass


class Account(Base):
    __tablename__ = "account"
    __table_args__ = {"schema": SCHEMA}
    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    email: Mapped[str] = mapped_column(Text, unique=True)
    password_hash: Mapped[str] = mapped_column(Text)
    role: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(UTC))


engine = create_async_engine(settings.database_url, pool_pre_ping=True)
is_postgres = engine.dialect.name == "postgresql"
if not is_postgres:  # the tests use SQLite, which has no schemas
    engine = engine.execution_options(schema_translate_map={SCHEMA: None})
Session = async_sessionmaker(engine, expire_on_commit=False)


async def create_tables() -> None:
    async with engine.begin() as conn:
        if is_postgres:
            await conn.execute(CreateSchema(SCHEMA, if_not_exists=True))
        await conn.run_sync(Base.metadata.create_all)


def _staff_count():
    return select(func.count()).select_from(Account).where(Account.role.in_(STAFF))


async def has_no_staff() -> bool:
    async with Session() as s:
        return await s.scalar(_staff_count()) == 0


async def add(email: str, password_hash: str, first_is_manager: bool, role: Role = "viewer") -> Account | None:
    """New staff may only view, except the first, who becomes the manager. Shoppers and businesses never see the
    dashboard and never become the manager. None if the email already has an account."""
    async with Session() as s:
        if is_postgres:  # two people signing up at once must not both be the first
            await s.execute(text("SELECT pg_advisory_xact_lock(:key)"), {"key": FIRST_ACCOUNT_LOCK})
        if role == "viewer" and first_is_manager and await s.scalar(_staff_count()) == 0:
            role = "manager"
        account = Account(email=email, password_hash=password_hash, role=role)
        s.add(account)
        try:
            await s.commit()
        except IntegrityError:
            return None
        return account


async def get(account_id: uuid.UUID) -> Account | None:
    async with Session() as s:
        return await s.get(Account, account_id)


async def by_email(email: str) -> Account | None:
    async with Session() as s:
        return await s.scalar(select(Account).where(Account.email == email))


async def everyone() -> list[Account]:
    async with Session() as s:
        return list(await s.scalars(select(Account).order_by(Account.created_at)))


async def set_role(account_id: uuid.UUID, role: StaffRole) -> Account | None:
    async with Session() as s:
        account = await s.get(Account, account_id)
        if account:
            account.role = role
            await s.commit()
        return account


async def remove(account_id: uuid.UUID) -> bool:
    async with Session() as s:
        result = await s.execute(delete(Account).where(Account.id == account_id))
        await s.commit()
        return result.rowcount > 0
