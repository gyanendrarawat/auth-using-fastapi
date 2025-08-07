from passlib.context import CryptContext
from pymongo import MongoClient
from fastapi import HTTPException, status
from pymongo.errors import ConnectionFailure, ServerSelectionTimeoutError, PyMongoError
from datetime import datetime, timezone, timedelta
from models.user import UserInDB
from typing import Optional
import jwt
import os

SECRET_KEY = os.getenv('SECRET_KEY')
ALGORITHM = "HS256"

MONGODB_CONNECTION_STRING=os.getenv('MONGODB_CONNECTION_STRING')
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

def get_mongo_client():
    try:
        client = MongoClient(MONGODB_CONNECTION_STRING, serverSelectionTimeoutMS=2000)
        client.admin.command('ping')  # check connection immediately
        return client
    except (ConnectionFailure, ServerSelectionTimeoutError) as e:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=f"Database connection failed: {str(e)}"
        )

def get_collections():
    client = get_mongo_client()
    db = client["cptm"]
    return db["users"], db["revoked_tokens"]

def hash_password(password: str) -> str:
    return pwd_context.hash(password)

def verify_password(plain_password, hashed_password) -> bool:
    return pwd_context.verify(plain_password, hashed_password)

def create_token(data: dict, expires_delta: timedelta) -> str:
    payload = data.copy()
    payload.update({"exp": datetime.now(timezone.utc) + expires_delta})
    return jwt.encode(payload, SECRET_KEY, algorithm=ALGORITHM)

def decode_token(token: str) -> dict:
    try:
        return jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
    except jwt.PyJWTError as e:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token")

def get_user(username: str) -> Optional[UserInDB]:
    try:
        users_collection, _ = get_collections()
        user = users_collection.find_one({"username": username})
        if user:
            return UserInDB(**user)
        return None
    except PyMongoError as e:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=f"Database query failed: {str(e)}"
        )

def save_refresh_token(username: str, token: str):
    try:
        users_collection, _ = get_collections()
        users_collection.update_one({"username": username}, {"$set": {"refresh_token": token}})
    except PyMongoError as e:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=f"Database update failed: {str(e)}"
        )

def clear_refresh_token(username: str):
    try:
        users_collection, _ = get_collections()
        users_collection.update_one({"username": username}, {"$unset": {"refresh_token": ""}})
    except PyMongoError as e:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=f"Database update failed: {str(e)}"
        )

def revoke_access_token(token: str):
    try:
        _, revoked_tokens = get_collections()
        timestamp = datetime.now().timestamp()
        revoked_tokens.insert_one({"token": token, "expired_at": timestamp})
    except PyMongoError as e:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=f"Database insert failed: {str(e)}"
        )

def check_revoked_access_tokens(token: str) -> bool:
    try:
        _, revoked_tokens = get_collections()
        token_doc = revoked_tokens.find_one({"token": token})
        return token_doc is not None
    except PyMongoError as e:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=f"Database query failed: {str(e)}"
        )