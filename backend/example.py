from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, ConfigDict
from sqlalchemy import BigInteger, String, Text, text, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

from db import get_db, get_transactional_db

router = APIRouter(prefix="/examples", tags=["examples"])


class Base(DeclarativeBase):
    pass


class AuthExample(Base):
    __tablename__ = "auth_example"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(100), nullable=False)
    memo: Mapped[str | None] = mapped_column(Text, nullable=True)


class AuthExampleCreate(BaseModel):
    name: str
    memo: str | None = None


class AuthExampleUpdate(BaseModel):
    name: str | None = None
    memo: str | None = None


class AuthExampleResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    memo: str | None = None


@router.post("/transaction/auto")
async def auto_transaction_example(
    db: AsyncSession = Depends(get_transactional_db),
):
    await db.execute(
        text(
            """
            INSERT INTO auth_example (name, memo)
            VALUES (:name, :memo)
            """
        ),
        {
            "name": "auto",
            "memo": "Committed automatically when the request succeeds.",
        },
    )

    return {"ok": True}


@router.post("/transaction/manual")
async def manual_transaction_example(
    db: AsyncSession = Depends(get_db),
):
    try:
        await db.execute(
            text(
                """
                INSERT INTO auth_example (name, memo)
                VALUES (:name, :memo)
                """
            ),
            {
                "name": "manual",
                "memo": "Committed manually after all work succeeds.",
            },
        )
        await db.commit()
    except Exception:
        await db.rollback()
        raise

    return {"ok": True}


@router.post("/transaction/rollback")
async def rollback_example(
    db: AsyncSession = Depends(get_transactional_db),
):
    await db.execute(
        text(
            """
            INSERT INTO auth_example (name, memo)
            VALUES (:name, :memo)
            """
        ),
        {
            "name": "rollback",
            "memo": "This row is rolled back because the API raises an error.",
        },
    )

    raise RuntimeError("Rollback example")


@router.post("/orm", response_model=AuthExampleResponse)
async def orm_insert_example(
    payload: AuthExampleCreate,
    db: AsyncSession = Depends(get_transactional_db),
):
    row = AuthExample(name=payload.name, memo=payload.memo)
    db.add(row)

    await db.flush()
    await db.refresh(row)

    return row


@router.get("/orm/{example_id}", response_model=AuthExampleResponse)
async def orm_select_one_example(
    example_id: int,
    db: AsyncSession = Depends(get_db),
):
    row = await db.get(AuthExample, example_id)
    if row is None:
        raise HTTPException(status_code=404, detail="Example not found")

    return row


@router.get("/orm", response_model=list[AuthExampleResponse])
async def orm_select_list_example(
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(
        select(AuthExample).order_by(AuthExample.id.desc()).limit(20)
    )
    return result.scalars().all()


@router.patch("/orm/{example_id}", response_model=AuthExampleResponse)
async def orm_update_example(
    example_id: int,
    payload: AuthExampleUpdate,
    db: AsyncSession = Depends(get_transactional_db),
):
    row = await db.get(AuthExample, example_id)
    if row is None:
        raise HTTPException(status_code=404, detail="Example not found")

    values = payload.model_dump(exclude_unset=True)
    for key, value in values.items():
        setattr(row, key, value)

    await db.flush()
    await db.refresh(row)

    return row


@router.delete("/orm/{example_id}")
async def orm_delete_example(
    example_id: int,
    db: AsyncSession = Depends(get_transactional_db),
):
    row = await db.get(AuthExample, example_id)
    if row is None:
        return {"deleted": False}

    await db.delete(row)

    return {"deleted": True}
