from fastapi import FastAPI, HTTPException, Header
from pydantic import BaseModel
from passlib.context import CryptContext
from datetime import datetime, timedelta, timezone
import sqlite3
import jwt
import uuid

app = FastAPI(title="Custom Auth & IdP Microservice", version="1.0")

SECRET_KEY = "super-secret-idp-key-change-in-prod"
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MIN = 15
REFRESH_TOKEN_EXPIRE_DAYS = 7

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

def get_db():
    conn = sqlite3.connect("idp.db", check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn

db = get_db()
db.execute("""
CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    email TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    role TEXT DEFAULT 'USER'
)
""")
db.execute("""
CREATE TABLE IF NOT EXISTS refresh_tokens (
    token_id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    revoked INTEGER DEFAULT 0
)
""")
db.commit()

class AuthRequest(BaseModel):
    email: str
    password: str

class RefreshRequest(BaseModel):
    refresh_token: str

def create_token(data: dict, expires_delta: timedelta):
    to_encode = data.copy()
    expire = datetime.now(timezone.utc) + expires_delta
    to_encode.update({"exp": expire})
    return jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)

@app.post("/auth/signup")
def signup(req: AuthRequest):
    user_id = str(uuid.uuid4())
    pw_hash = pwd_context.hash(req.password)
    try:
        db.execute("INSERT INTO users (id, email, password_hash) VALUES (?, ?, ?)", (user_id, req.email, pw_hash))
        db.commit()
    except sqlite3.IntegrityError:
        raise HTTPException(status_code=400, detail="Email already registered")
    return {"message": "User created", "user_id": user_id}

@app.post("/auth/login")
def login(req: AuthRequest):
    user = db.execute("SELECT * FROM users WHERE email = ?", (req.email,)).fetchone()
    if not user or not pwd_context.verify(req.password, user["password_hash"]):
        raise HTTPException(status_code=401, detail="Invalid email or password")
    
    access_token = create_token({"sub": user["id"], "email": user["email"], "role": user["role"]}, timedelta(minutes=ACCESS_TOKEN_EXPIRE_MIN))
    jti = str(uuid.uuid4())
    refresh_exp = datetime.now(timezone.utc) + timedelta(days=REFRESH_TOKEN_EXPIRE_DAYS)
    refresh_token = create_token({"sub": user["id"], "jti": jti, "type": "refresh"}, timedelta(days=REFRESH_TOKEN_EXPIRE_DAYS))
    
    db.execute("INSERT INTO refresh_tokens (token_id, user_id, expires_at) VALUES (?, ?, ?)", (jti, user["id"], refresh_exp.isoformat()))
    db.commit()
    return {"access_token": access_token, "refresh_token": refresh_token, "token_type": "bearer"}

@app.post("/auth/refresh")
def refresh_tokens(req: RefreshRequest):
    try:
        payload = jwt.decode(req.refresh_token, SECRET_KEY, algorithms=[ALGORITHM])
        if payload.get("type") != "refresh":
            raise HTTPException(status_code=401, detail="Invalid token type")
    except jwt.PyJWTError:
        raise HTTPException(status_code=401, detail="Invalid or expired refresh token")
    
    jti = payload.get("jti")
    user_id = payload.get("sub")
    row = db.execute("SELECT * FROM refresh_tokens WHERE token_id = ?", (jti,)).fetchone()
    
    if not row or row["revoked"] == 1:
        db.execute("UPDATE refresh_tokens SET revoked = 1 WHERE user_id = ?", (user_id,))
        db.commit()
        raise HTTPException(status_code=401, detail="Token revoked or reused. All sessions logged out.")
    
    db.execute("UPDATE refresh_tokens SET revoked = 1 WHERE token_id = ?", (jti,))
    user = db.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    
    new_access = create_token({"sub": user["id"], "email": user["email"], "role": user["role"]}, timedelta(minutes=ACCESS_TOKEN_EXPIRE_MIN))
    new_jti = str(uuid.uuid4())
    new_exp = datetime.now(timezone.utc) + timedelta(days=REFRESH_TOKEN_EXPIRE_DAYS)
    new_refresh = create_token({"sub": user["id"], "jti": new_jti, "type": "refresh"}, timedelta(days=REFRESH_TOKEN_EXPIRE_DAYS))
    
    db.execute("INSERT INTO refresh_tokens (token_id, user_id, expires_at) VALUES (?, ?, ?)", (new_jti, user["id"], new_exp.isoformat()))
    db.commit()
    return {"access_token": new_access, "refresh_token": new_refresh}

@app.get("/auth/me")
def get_me(authorization: str = Header(None)):
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Missing Bearer token")
    token = authorization.split(" ")[1]
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        return {"user_id": payload["sub"], "email": payload["email"], "role": payload["role"]}
    except jwt.PyJWTError:
        raise HTTPException(status_code=401, detail="Invalid or expired access token")

@app.post("/auth/logout-all")
def logout_all(authorization: str = Header(None)):
    user_info = get_me(authorization)
    db.execute("UPDATE refresh_tokens SET revoked = 1 WHERE user_id = ?", (user_info["user_id"],))
    db.commit()
    return {"message": "Logged out from all active sessions"}
