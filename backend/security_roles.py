from fastapi import HTTPException

def require_role(user_role: str, required_role: str):

    if user_role != required_role:
        raise HTTPException(
            status_code=403,
            detail="You do not have permission to access this resource"
        )