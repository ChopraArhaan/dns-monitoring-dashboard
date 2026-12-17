"""CRUD endpoints for server-side saved filter views."""

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.session import get_db
from app.models.saved_view import SavedView
from app.schemas.analytics import SavedViewCreate, SavedViewRead

router = APIRouter(prefix="/api/v1/views", tags=["saved-views"])


@router.get("", response_model=list[SavedViewRead])
async def list_views(db: AsyncSession = Depends(get_db)) -> list[SavedView]:
    """List all saved filter views."""
    rows = (
        (await db.execute(select(SavedView).order_by(SavedView.created_at.desc()))).scalars().all()
    )
    return list(rows)


@router.post("", response_model=SavedViewRead, status_code=status.HTTP_201_CREATED)
async def create_view(
    payload: SavedViewCreate,
    db: AsyncSession = Depends(get_db),
) -> SavedView:
    """Create a new saved filter view."""
    existing = (
        await db.execute(select(SavedView).where(SavedView.name == payload.name))
    ).scalar_one_or_none()
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Saved view '{payload.name}' already exists",
        )
    view = SavedView(
        name=payload.name,
        description=payload.description,
        filters=payload.filters,
    )
    db.add(view)
    await db.commit()
    await db.refresh(view)
    return view


@router.delete("/{view_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_view(view_id: int, db: AsyncSession = Depends(get_db)) -> None:
    """Delete a saved filter view by ID."""
    view = (await db.execute(select(SavedView).where(SavedView.id == view_id))).scalar_one_or_none()
    if view is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Saved view not found")
    await db.delete(view)
    await db.commit()
