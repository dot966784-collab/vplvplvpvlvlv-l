import os

SECRET_KEY = os.getenv("SECRET_KEY", "VPL_SECRET_KEY_123")
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_DAYS = 7

MONGO_URI = os.getenv("MONGO_URI", "mongodb+srv://admin:123456qwerty@cluster0.mvdyb6h.mongodb.net/?appName=Cluster0")
MONGO_DB_NAME = os.getenv("MONGO_DB_NAME", "vpldb3")