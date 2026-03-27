from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session
from database import SessionLocal
from schemas.user_schema import UserCreate, UserLogin, RefreshRequest, LogoutRequest
from security import get_current_user
from fastapi import Depends
from security import require_admin
from security import create_access_token
from sqlalchemy import text
from services.auth_service import (
    register_user,
    authenticate_user,
    create_login_tokens,
    refresh_access_token,
    logout_user
)
from security import verify_token
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from fastapi.responses import HTMLResponse
from fastapi import Request, Form
from fastapi.responses import RedirectResponse
import secrets



router = APIRouter()
security = HTTPBearer()


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


@router.post("/register")
def register(user: UserCreate, db: Session = Depends(get_db)):

    result = register_user(db, user.email, user.password)

    if result is None:
        raise HTTPException(status_code=400, detail="Email already registered")

    return {"message": "User registered successfully"}


@router.post("/login")
def login(user: UserLogin, db: Session = Depends(get_db)):

    db_user = authenticate_user(db, user.email, user.password)

    if not db_user:
        raise HTTPException(status_code=401, detail="Invalid email or password")

    access_token, refresh_token = create_login_tokens(db, db_user)

    return {
        "access_token": access_token,
        "refresh_token": refresh_token,
        "token_type": "bearer"
    }


@router.post("/refresh")
def refresh(request: RefreshRequest, db: Session = Depends(get_db)):

    token = refresh_access_token(db, request.refresh_token)

    if not token:
        raise HTTPException(status_code=401, detail="Invalid refresh token")

    return {"access_token": token}


@router.post("/logout")
def logout(request: LogoutRequest, db: Session = Depends(get_db)):

    deleted = logout_user(db, request.refresh_token)

    if deleted == 0:
        raise HTTPException(status_code=404, detail="Session not found")

    return {"message": "Logged out successfully"}


from sqlalchemy import text

@router.get("/profile")
def profile(user = Depends(get_current_user)):

    return {
        "id": user.id,
        "email": user.email,
        "role": user.role
    }





@router.get("/admin")
def admin_dashboard(user = Depends(require_admin)):

    return {
        "message": "Welcome Admin",
        "user": user.email
    }



import secrets
from datetime import datetime, timedelta


@router.get("/authorize")
def authorize(request: Request,
              client_id: str,
              redirect_uri: str,
              db: Session = Depends(get_db)):

   
    user_id = request.session.get("user_id")

    
    if not user_id:
        return RedirectResponse(
        url=f"/login-page?client_id={client_id}&redirect_uri={redirect_uri}"
    )

    
    client = db.execute(
        text("SELECT * FROM oauth_clients WHERE client_id = :client_id"),
        {"client_id": client_id}
    ).fetchone()

    if not client or client.redirect_uri != redirect_uri:
        raise HTTPException(status_code=400, detail="Invalid client")

    
    code = secrets.token_hex(16)

    db.execute(
        text("""
        INSERT INTO authorization_codes (user_id, code, expires_at)
        VALUES (:user_id, :code, NOW() + INTERVAL '5 minutes')
        """),
        {
            "user_id": user_id,
            "code": code
        }
    )

    db.commit()

    
    return RedirectResponse(
        url=f"{redirect_uri}?code={code}"
    )

@router.post("/token")
def exchange_token(code: str,
                   client_id: str,
                   client_secret: str,
                   db: Session = Depends(get_db)):

    client = db.execute(
        text("""
        SELECT * FROM oauth_clients
        WHERE client_id = :client_id AND client_secret = :client_secret
        """),
        {"client_id": client_id, "client_secret": client_secret}
    ).fetchone()

    if not client:
        raise HTTPException(status_code=401, detail="Invalid client")

    auth_code = db.execute(
        text("""
        SELECT * FROM authorization_codes
        WHERE code = :code AND expires_at > NOW()
        """),
        {"code": code}
    ).fetchone()

    if not auth_code:
        raise HTTPException(status_code=400, detail="Invalid or expired code")

    access_token = create_access_token({"user_id": auth_code.user_id})

    return {
        "access_token": access_token,
        "token_type": "bearer"
    }





@router.get("/login-page", response_class=HTMLResponse)
def login_page(client_id: str, redirect_uri: str):
    return f"""
    <form action="/login-form" method="post">
        <input type="hidden" name="client_id" value="{client_id}" />
        <input type="hidden" name="redirect_uri" value="{redirect_uri}" />

        <input name="email" placeholder="Email"/>
        <input name="password" type="password" placeholder="Password"/>
        <button type="submit">Login</button>
    </form>
    """



from sqlalchemy import text   # make sure this is imported

@router.post("/login-form")
def login_form(request: Request,
               email: str = Form(...),
               password: str = Form(...),
               client_id: str = Form(...),
               redirect_uri: str = Form(...),
               db: Session = Depends(get_db)):

    user = authenticate_user(db, email, password)

    if not user:
        raise HTTPException(status_code=401, detail="Invalid credentials")

    # ✅ store session (existing)
    request.session["user_id"] = user.id

    # 🔥 ADD THIS HERE (NEW)
    db.execute(
        text("INSERT INTO active_sessions (user_id) VALUES (:user_id)"),
        {"user_id": user.id}
    )
    db.commit()

    # ✅ redirect (existing)
    return RedirectResponse(
        url=f"/authorize?client_id={client_id}&redirect_uri={redirect_uri}",
        status_code=302
    )



@router.get("/test")
def test():
    return {"message": "working"}



@router.get("/test-callback")
def test_callback(code: str):
    return {
        "message": "OAuth Success",
        "authorization_code": code
    }