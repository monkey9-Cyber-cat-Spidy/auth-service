from typing import List
from fastapi import APIRouter, Depends, Query, HTTPException, status
from sqlalchemy import select, or_
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_db, require_permission
from app.models.user import User
from app.models.role import Role
from app.schemas.user import UserRead, UserUpdate

router = APIRouter(
    dependencies=[Depends(require_permission("users", "admin"))]
)


@router.get("", response_model=List[UserRead])
async def list_users(
    page: int = Query(1, ge=1),
    limit: int = Query(20, ge=1, le=100),
    search: str = Query(None),
    db: AsyncSession = Depends(get_db),
):
    """
    List all users with pagination and optional search (admin only).
    """
    offset = (page - 1) * limit
    query = select(User)

    if search:
        search_filter = f"%{search}%"
        query = query.where(
            or_(
                User.email.ilike(search_filter),
                User.username.ilike(search_filter),
                User.full_name.ilike(search_filter),
            )
        )

    query = query.offset(offset).limit(limit).order_by(User.created_at.desc())
    result = await db.execute(query)
    return result.scalars().all()


@router.get("/{user_id}", response_model=UserRead)
async def get_user(
    user_id: str,
    db: AsyncSession = Depends(get_db),
):
    """
    Retrieve a single user by ID (admin only).
    """
    result = await db.execute(select(User).where(User.id == user_id))
    user = result.scalar_one_or_none()
    if not user:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")
    return user


@router.patch("/{user_id}", response_model=UserRead)
async def update_user(
    user_id: str,
    req: UserUpdate,
    db: AsyncSession = Depends(get_db),
):
    """
    Update specific user attributes (admin only).
    """
    result = await db.execute(select(User).where(User.id == user_id))
    user = result.scalar_one_or_none()
    if not user:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")

    for key, value in req.model_dump(exclude_unset=True).items():
        setattr(user, key, value)

    db.add(user)
    await db.commit()
    await db.refresh(user)
    return user


@router.delete("/{user_id}", response_model=UserRead)
async def delete_user(
    user_id: str,
    db: AsyncSession = Depends(get_db),
):
    """
    Soft-delete a user by setting is_active=False (admin only).
    """
    result = await db.execute(select(User).where(User.id == user_id))
    user = result.scalar_one_or_none()
    if not user:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")

    user.is_active = False
    db.add(user)
    await db.commit()
    await db.refresh(user)
    return user


@router.post("/{user_id}/roles", response_model=UserRead)
async def assign_role_to_user(
    user_id: str,
    role_name: str = Query(..., description="Name of the role to assign"),
    db: AsyncSession = Depends(get_db),
):
    """
    Assign a named role to a user (admin only).
    """
    result = await db.execute(select(User).where(User.id == user_id))
    user = result.scalar_one_or_none()
    if not user:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")

    result_role = await db.execute(select(Role).where(Role.name == role_name))
    role = result_role.scalar_one_or_none()
    if not role:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Role '{role_name}' not found",
        )

    if role not in user.roles:
        user.roles.append(role)
        db.add(user)
        await db.commit()
        await db.refresh(user)

    return user


@router.delete("/{user_id}/roles/{role_id}", response_model=UserRead)
async def remove_role_from_user(
    user_id: str,
    role_id: int,
    db: AsyncSession = Depends(get_db),
):
    """
    Remove a role from a user (admin only).
    """
    result = await db.execute(select(User).where(User.id == user_id))
    user = result.scalar_one_or_none()
    if not user:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")

    role_to_remove = next((r for r in user.roles if r.id == role_id), None)
    if not role_to_remove:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Role not associated with this user",
        )

    user.roles.remove(role_to_remove)
    db.add(user)
    await db.commit()
    await db.refresh(user)
    return user
