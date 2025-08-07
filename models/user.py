from pydantic import BaseModel
from typing import Optional,Literal

class User(BaseModel):
    username: str
    first_name: Optional[str]
    last_name: Optional[str]
    role: Literal["teamAnzen","teamJarvis"]
    disabled: Optional[bool] = False

class UserInDB(User):
    hashed_password: str
    refresh_token: Optional[str] = None

class Token(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"

class TokenData(BaseModel):
    username: str | None = None

class Userlogin(BaseModel):
    username:str
    password:str