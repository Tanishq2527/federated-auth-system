from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session
from sqlalchemy import text
from database import SessionLocal

router = APIRouter(prefix="/users", tags=["Users"])


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


@router.get("/")
def get_all_users(db: Session = Depends(get_db)):

    users = db.execute(
        text("SELECT id, email, role FROM users")
    ).fetchall()

    return {"users": users}