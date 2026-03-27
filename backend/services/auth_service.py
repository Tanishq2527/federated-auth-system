from sqlalchemy import text
from security import hash_password, verify_password, create_access_token, create_refresh_token

def register_user(db, email, password):

    result = db.execute(
        text("SELECT * FROM users WHERE email = :email"),
        {"email": email}
    ).fetchone()

    if result:
        return None

    hashed_password = hash_password(password)

    db.execute(
        text("INSERT INTO users (email, password_hash) VALUES (:email, :password_hash)"),
        {"email": email, "password_hash": hashed_password}
    )

    db.commit()

    return True


def authenticate_user(db, email, password):

    result = db.execute(
        text("SELECT * FROM users WHERE email = :email"),
        {"email": email}
    ).fetchone()

    if not result:
        return None

    if not verify_password(password, result.password_hash):
        return None

    return result


def create_login_tokens(db, user):

    access_token = create_access_token({"user_id": user.id})
    refresh_token = create_refresh_token()

    db.execute(
        text("""
        INSERT INTO sessions (user_id, refresh_token, expires_at)
        VALUES (:user_id, :refresh_token, NOW() + INTERVAL '7 days')
        """),
        {"user_id": user.id, "refresh_token": refresh_token}
    )

    db.commit()

    return access_token, refresh_token


def refresh_access_token(db, refresh_token):

    session = db.execute(
        text("""
        SELECT * FROM sessions
        WHERE refresh_token = :refresh_token
        AND expires_at > NOW()
        """),
        {"refresh_token": refresh_token}
    ).fetchone()

    if not session:
        return None

    return create_access_token({"user_id": session.user_id})


def logout_user(db, refresh_token):

    result = db.execute(
        text("DELETE FROM sessions WHERE refresh_token = :refresh_token"),
        {"refresh_token": refresh_token}
    )

    db.commit()

    return result.rowcount