from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.security import OAuth2PasswordRequestForm, OAuth2PasswordBearer
from models.user import *
from typing import Annotated
from services.auth import (
    get_user,
    verify_password,
    create_token,
    decode_token,
    save_refresh_token,
    clear_refresh_token,
    revoke_access_token,
    check_revoked_access_tokens,
)
from datetime import timedelta
from jwt.exceptions import InvalidTokenError

ACCESS_TOKEN_EXPIRE_MINUTES = 5
REFRESH_TOKEN_EXPIRE_DAYS = 15

router = APIRouter()
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="login")


def get_current_user(token: Annotated[str, Depends(oauth2_scheme)]):
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Invalid authentication credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )

    try:
        print("token==>",token)
        payload = decode_token(token)
        print("==>",payload)
        username = payload.get("sub")
        if username is None:
            print("no such username==>")
            raise credentials_exception

        if check_revoked_access_tokens(token):
            raise HTTPException(status_code=401, detail="Access token has been revoked")

        user = get_user(username=username)
        if user is None:
            print("=>> failed to get user")
            raise credentials_exception

        return user

    except InvalidTokenError:
        raise credentials_exception
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=503, detail=f"Unexpected error: {str(e)}")


@router.post("/login", response_model=Token)
def login(form_data: OAuth2PasswordRequestForm = Depends()):
    try:
        user = get_user(form_data.username)
    except HTTPException as e:
        raise e  # Forward 503 errors from DB
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Unexpected error: {str(e)}")

    if not user or not verify_password(form_data.password, user.hashed_password):
        raise HTTPException(status_code=401, detail="Incorrect username or password")

    user_data = {
        "sub": user.username,
        "role": user.role,
        "first_name": user.first_name,
        "last_name": user.last_name,
    }

    access_token = create_token(user_data, timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES))
    refresh_token = create_token(user_data, timedelta(days=REFRESH_TOKEN_EXPIRE_DAYS))

    try:
        save_refresh_token(user.username, refresh_token)
    except HTTPException as e:
        raise e
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Unexpected error: {str(e)}")

    return Token(access_token=access_token, refresh_token=refresh_token)


@router.post("/refresh", response_model=Token)
def refresh_token(refresh_token: str):
    try:
        payload = decode_token(refresh_token)
        username = payload.get("sub")
    except InvalidTokenError:
        raise HTTPException(status_code=401, detail="Invalid refresh token")

    try:
        user = get_user(username)
    except HTTPException as e:
        raise e

    if not user or user.refresh_token != refresh_token:
        raise HTTPException(status_code=401, detail="Invalid or expired refresh token")

    user_data = {
        "sub": user.username,
        "role": user.role,
        "first_name": user.first_name,
        "last_name": user.last_name,
    }

    access_token = create_token(user_data, timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES))
    new_refresh_token = create_token(user_data, timedelta(days=REFRESH_TOKEN_EXPIRE_DAYS))

    try:
        save_refresh_token(username, new_refresh_token)
    except HTTPException as e:
        raise e

    return Token(access_token=access_token, refresh_token=new_refresh_token)


@router.post("/logout")
def logout(refresh_token: str, access_token: str):
    try:
        payload = decode_token(refresh_token)
        username = payload.get("sub")
    except InvalidTokenError:
        raise HTTPException(status_code=401, detail="Invalid refresh token")

    try:
        user = get_user(username)
    except HTTPException as e:
        raise e

    if not user or user.refresh_token != refresh_token:
        raise HTTPException(status_code=401, detail="Invalid refresh token")

    try:
        revoke_access_token(access_token)
        clear_refresh_token(username)
    except HTTPException as e:
        raise e
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Logout failed: {str(e)}")

    return {"message": "Logged out successfully"}


@router.get("/users/me", response_model=User)
def get_active_user(current_user: Annotated[User, Depends(get_current_user)]):
    return current_user
