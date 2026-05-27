from fastapi import APIRouter, HTTPException, Depends
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel
import bcrypt
import jwt
from datetime import datetime, timedelta, timezone
from core.config import SECRET_KEY, ALGORITHM, ACCESS_TOKEN_EXPIRE_DAYS
from core.database import get_collection

router = APIRouter()
security = HTTPBearer()

users = get_collection("users")

class AuthRequest(BaseModel):
    login: str
    password: str

def hash_password(password: str) -> str:
    salt = bcrypt.gensalt()
    return bcrypt.hashpw(password.encode(), salt).decode()

def verify_password(password: str, hashed: str) -> bool:
    return bcrypt.checkpw(password.encode(), hashed.encode())

def create_token(login: str) -> str:
    expire = datetime.now(timezone.utc) + timedelta(days=ACCESS_TOKEN_EXPIRE_DAYS)
    payload = {"sub": login, "exp": expire}
    return jwt.encode(payload, SECRET_KEY, algorithm=ALGORITHM)

def get_current_user(credentials: HTTPAuthorizationCredentials = Depends(security)):
    token = credentials.credentials
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        login = payload.get("sub")
        if login is None:
            raise HTTPException(401, "Невалид токен")
        return login
    except jwt.PyJWTError:
        raise HTTPException(401, "Невалид токен")
    
@router.post("/register")
def register(data: AuthRequest):
    if users.find_one({"login": data.login}):
        raise HTTPException(400, "Логин уже занят")
    users.insert_one({
        "login": data.login,
        "password": hash_password(data.password),
        "status": 0,
        "balance": 0,
        "banned": False
    })
    token = create_token(data.login)
    return {"access_token": token, "login": data.login}

@router.post("/login")
def login(data: AuthRequest):
    user = users.find_one({"login": data.login})
    if not user or not verify_password(data.password, user["password"]):
        raise HTTPException(401, "Неверный логин или пароль")
    token = create_token(data.login)
    return {"access_token": token, "login": data.login}

@router.get("/me")
def me(login: str = Depends(get_current_user)):
    return {"login": login}