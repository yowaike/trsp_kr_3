from pydantic import BaseModel
from typing import Optional

class UserBase(BaseModel):
    username: str

class UserCreate(UserBase):
    password: str

class UserLogin(UserBase):
    password: str

class User(UserBase):
    id: Optional[int] = None
    role: str = "guest"

class UserInDB(UserBase):
    hashed_password: str
    role: str = "guest"

class Token(BaseModel):
    access_token: str
    token_type: str

class TodoBase(BaseModel):
    title: str
    description: Optional[str] = None

class TodoCreate(TodoBase):
    pass

class TodoUpdate(TodoBase):
    completed: Optional[bool] = None

class Todo(TodoBase):
    id: int
    completed: bool = False
    owner: Optional[str] = None