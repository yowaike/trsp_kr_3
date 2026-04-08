from fastapi import FastAPI, Depends, HTTPException, status, Request
from fastapi.security import HTTPBasic, HTTPBasicCredentials, OAuth2PasswordBearer, OAuth2PasswordRequestForm
from passlib.context import CryptContext
from jose import jwt, JWTError
from datetime import datetime, timedelta
from typing import Optional
import secrets
import os
from dotenv import load_dotenv
from models import UserCreate, UserLogin, Token, TodoCreate, TodoUpdate, Todo
from database import get_db, init_db

load_dotenv()

MODE = os.getenv("MODE", "DEV")
DOCS_USER = os.getenv("DOCS_USER", "admin")
DOCS_PASSWORD = os.getenv("DOCS_PASSWORD", "docs_secret")
SECRET_KEY = os.getenv("SECRET_KEY", "my_super_secret_key_123")
ALGORITHM = os.getenv("ALGORITHM", "HS256")
ACCESS_TOKEN_EXPIRE_MINUTES = int(os.getenv("ACCESS_TOKEN_EXPIRE_MINUTES", "30"))

app = FastAPI(title="Контрольная работа №3")

pwd_context = CryptContext(schemes=["pbkdf2_sha256"], deprecated="auto")

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="token")

fake_users_db = {}
security = HTTPBasic()

def verify_password(plain_password, hashed_password):
    return pwd_context.verify(plain_password, hashed_password)

def get_password_hash(password):
    return pwd_context.hash(password)

def create_access_token(data: dict, expires_delta: Optional[timedelta] = None):
    to_encode = data.copy()
    if expires_delta:
        expire = datetime.utcnow() + expires_delta
    else:
        expire = datetime.utcnow() + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    to_encode.update({"exp": expire})
    encoded_jwt = jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)
    return encoded_jwt

def authenticate_user(username: str, password: str):
    user = fake_users_db.get(username)
    if not user:
        pwd_context.verify("dummy", "$2b$12$dummyhash")
        raise HTTPException(
            status_code=404,
            detail="User not found",
            headers={"WWW-Authenticate": "Bearer"}
        )
    if not verify_password(password, user["hashed_password"]):
        raise HTTPException(
            status_code=401,
            detail="Authorization failed",
            headers={"WWW-Authenticate": "Bearer"}
        )
    return user

@app.get("/auth/basic/login")
async def login_basic(credentials: HTTPBasicCredentials = Depends(security)):
    if credentials.username == "user1" and credentials.password == "password123":
        return {"message": f"You got my secret, welcome {credentials.username}"}
    raise HTTPException(
        status_code=401,
        detail="Incorrect credentials",
        headers={"WWW-Authenticate": "Basic"}
    )

@app.post("/register")
async def register(user: UserCreate):
    for existing_user in fake_users_db:
        if secrets.compare_digest(existing_user, user.username):
            raise HTTPException(status_code=409, detail="User already exists")
    
    hashed_password = get_password_hash(user.password)
    fake_users_db[user.username] = {
        "username": user.username,
        "hashed_password": hashed_password,
        "role": "user" 
    }
    return {"message": "New user created"}

@app.get("/login")
async def login_get(credentials: HTTPBasicCredentials = Depends(security)):
    try:
        user = authenticate_user(credentials.username, credentials.password)
    except HTTPException as e:
        raise HTTPException(
            status_code=e.status_code,
            detail=e.detail,
            headers={"WWW-Authenticate": "Basic"}
        )
    return {"message": f"Welcome, {credentials.username}!"}

if MODE == "PROD":
    app.docs_url = None
    app.redoc_url = None
    app.openapi_url = None
elif MODE == "DEV":
    app.docs_url = None
    app.redoc_url = None
    app.openapi_url = "/openapi.json"

    async def check_docs_auth(credentials: HTTPBasicCredentials = Depends(security)):
        if not (secrets.compare_digest(credentials.username, DOCS_USER) and 
                secrets.compare_digest(credentials.password, DOCS_PASSWORD)):
            raise HTTPException(
                status_code=401,
                detail="Unauthorized",
                headers={"WWW-Authenticate": "Basic"}
            )
        return credentials.username

    @app.get("/docs", include_in_schema=False)
    async def custom_docs(username: str = Depends(check_docs_auth)):
        from fastapi.openapi.docs import get_swagger_ui_html
        return get_swagger_ui_html(openapi_url="/openapi.json", title="Docs")

    @app.get("/openapi.json", include_in_schema=False)
    async def custom_openapi(username: str = Depends(check_docs_auth)):
        return app.openapi()
    
else:
    app.docs_url = None
    app.redoc_url = None
    app.openapi_url = None

@app.post("/token", response_model=Token)
async def login_for_oauth2(form_data: OAuth2PasswordRequestForm = Depends()):
    try:
        user = authenticate_user(form_data.username, form_data.password)
    except HTTPException as e:
        raise HTTPException(status_code=e.status_code, detail=e.detail)
    
    access_token = create_access_token(
        data={"sub": form_data.username, "role": user.get("role", "user")}
    )
    return {"access_token": access_token, "token_type": "bearer"}

@app.post("/login", response_model=Token)
async def login_jwt(user: UserLogin):
    try:
        db_user = authenticate_user(user.username, user.password)
    except HTTPException as e:
        raise HTTPException(status_code=e.status_code, detail=e.detail)
    
    access_token = create_access_token(
        data={"sub": user.username, "role": db_user.get("role", "user")}
    )
    return {"access_token": access_token, "token_type": "bearer"}

async def get_current_user(token: str = Depends(oauth2_scheme)):
    credentials_exception = HTTPException(
        status_code=401,
        detail="Could not validate credentials",
        headers={"WWW-Authenticate": "Bearer"}
    )
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        username: str = payload.get("sub")
        role: str = payload.get("role", "guest")
        if username is None:
            raise credentials_exception
        return {"username": username, "role": role}
    except JWTError:
        raise credentials_exception

@app.get("/protected_resource")
async def protected_resource(current_user: dict = Depends(get_current_user)):
    return {"message": "Access granted", "user": current_user["username"]}

def check_role(required_roles: list):
    def role_checker(current_user: dict = Depends(get_current_user)):
        if current_user["role"] not in required_roles:
            raise HTTPException(
                status_code=403,
                detail=f"Role {current_user['role']} not allowed"
            )
        return current_user
    return role_checker

@app.get("/admin/panel")
async def admin_panel(current_user: dict = Depends(check_role(["admin"]))):
    return {"message": "Welcome to admin panel", "user": current_user["username"]}

@app.get("/user/dashboard")
async def user_dashboard(current_user: dict = Depends(check_role(["admin", "user"]))):
    return {"message": "Welcome to dashboard", "user": current_user["username"]}

@app.get("/public/info")
async def public_info(current_user: dict = Depends(check_role(["admin", "user", "guest"]))):
    return {"message": "Public information"}

@app.post("/register/db")
async def register_db(user: UserCreate):
    conn = get_db()
    cursor = conn.cursor()
    
    cursor.execute("SELECT id FROM users WHERE username = ?", (user.username,))
    if cursor.fetchone():
        conn.close()
        raise HTTPException(status_code=409, detail="User already exists")
    
    hashed_password = get_password_hash(user.password)
    cursor.execute(
        "INSERT INTO users (username, password, role) VALUES (?, ?, ?)",
        (user.username, hashed_password, "user")
    )
    conn.commit()
    conn.close()
    return {"message": "User registered successfully!"}

@app.post("/login/db", response_model=Token)
async def login_db(user: UserLogin):
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute(
        "SELECT id, username, password, role FROM users WHERE username = ?",
        (user.username,)
    )
    db_user = cursor.fetchone()
    conn.close()
    
    if not db_user:
        pwd_context.verify("dummy", "$2b$12$dummyhash")
        raise HTTPException(status_code=404, detail="User not found")
    
    if not verify_password(user.password, db_user["password"]):
        raise HTTPException(status_code=401, detail="Authorization failed")
    
    access_token = create_access_token(
        data={"sub": user.username, "role": db_user["role"]}
    )
    return {"access_token": access_token, "token_type": "bearer"}

@app.post("/todos", response_model=Todo, status_code=201)
async def create_todo(todo: TodoCreate, current_user: dict = Depends(get_current_user)):
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute(
        "INSERT INTO todos (title, description, completed, owner) VALUES (?, ?, ?, ?)",
        (todo.title, todo.description, 0, current_user["username"])
    )
    todo_id = cursor.lastrowid
    conn.commit()
    conn.close()
    
    return Todo(
        id=todo_id,
        title=todo.title,
        description=todo.description,
        completed=False,
        owner=current_user["username"]
    )

@app.get("/todos/{todo_id}", response_model=Todo)
async def get_todo(todo_id: int):
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute(
        "SELECT id, title, description, completed, owner FROM todos WHERE id = ?",
        (todo_id,)
    )
    todo = cursor.fetchone()
    conn.close()
    if not todo:
        raise HTTPException(status_code=404, detail="Todo not found")
    return Todo(
        id=todo["id"],
        title=todo["title"],
        description=todo["description"],
        completed=bool(todo["completed"]),
        owner=todo["owner"]
    )

@app.put("/todos/{todo_id}", response_model=Todo)
async def update_todo(todo_id: int, todo_update: TodoUpdate):
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("SELECT id FROM todos WHERE id = ?", (todo_id,))
    if not cursor.fetchone():
        conn.close()
        raise HTTPException(status_code=404, detail="Todo not found")
    
    completed_value = 1 if todo_update.completed else 0 if todo_update.completed is not None else 0
    
    cursor.execute(
        "UPDATE todos SET title = ?, description = ?, completed = ? WHERE id = ?",
        (todo_update.title, todo_update.description, completed_value, todo_id)
    )
    conn.commit()
    
    cursor.execute(
        "SELECT id, title, description, completed, owner FROM todos WHERE id = ?",
        (todo_id,)
    )
    updated_todo = cursor.fetchone()
    conn.close()
    return Todo(
        id=updated_todo["id"],
        title=updated_todo["title"],
        description=updated_todo["description"],
        completed=bool(updated_todo["completed"]),
        owner=updated_todo["owner"]
    )

@app.delete("/todos/{todo_id}")
async def delete_todo(todo_id: int):
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("SELECT id FROM todos WHERE id = ?", (todo_id,))
    if not cursor.fetchone():
        conn.close()
        raise HTTPException(status_code=404, detail="Todo not found")
    cursor.execute("DELETE FROM todos WHERE id = ?", (todo_id,))
    conn.commit()
    conn.close()
    return {"message": "Todo deleted successfully"}

@app.get("/todos")
async def list_todos():
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("SELECT id, title, description, completed, owner FROM todos")
    todos = cursor.fetchall()
    conn.close()
    return [
        Todo(
            id=todo["id"],
            title=todo["title"],
            description=todo["description"],
            completed=bool(todo["completed"]),
            owner=todo["owner"]
        )
        for todo in todos
    ]

@app.on_event("startup")
async def startup_event():
    init_db()
    if "admin" not in fake_users_db:
        fake_users_db["admin"] = {
            "username": "admin",
            "hashed_password": get_password_hash("admin123"),
            "role": "admin"
        }

@app.get("/")
async def root():
    return {
        "message": "Контрольная работа №3",
        "mode": MODE,
        "docs": "/docs (только если DEV режим и аутентификация)"
    }

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)