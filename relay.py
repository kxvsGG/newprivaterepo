from fastapi import FastAPI, Request, HTTPException, Header
from fastapi.responses import JSONResponse
import json
import os
import pyotp
import aiohttp
from slowapi import Limiter
from slowapi.util import get_remote_address
from slowapi.errors import RateLimitExceeded

app = FastAPI(title="Webhook Relay Protector")
limiter = Limiter(key_func=get_remote_address)
app.state.limiter = limiter

DB_FILE = "webhook_db.json"

async def load_db():
    if os.path.exists(DB_FILE):
        with open(DB_FILE, "r") as f:
            return json.load(f)
    return {}

@app.exception_handler(RateLimitExceeded)
async def rate_limit_handler(request: Request, exc: RateLimitExceeded):
    return JSONResponse(status_code=429, content={"detail": "Rate limit exceeded"})

@app.get("/health")
async def health_check():
    return {"status": "healthy"}

@app.post("/send/{relay_id}")
@limiter.limit("10/minute")  # 10 requests per minute per IP – adjust if needed
async def protected_forward(relay_id: str, request: Request, authorization: str = Header(None)):
    db = await load_db()
    if relay_id not in db:
        raise HTTPException(status_code=404, detail="Relay ID not found")

    entry = db[relay_id]
    totp = pyotp.TOTP(entry["totp_secret"])

    # Verify TOTP code (30-second window)
    if not authorization or not totp.verify(authorization, valid_window=1):
        raise HTTPException(status_code=401, detail="Invalid or expired TOTP code")

    # Block dangerous methods
    if request.method in ["DELETE", "PATCH", "GET"]:
        raise HTTPException(status_code=405, detail="Method not allowed")

    # Read payload
    try:
        payload = await request.json()
    except:
        raise HTTPException(status_code=400, detail="Invalid JSON payload")

    # Forward to real Discord webhook
    async with aiohttp.ClientSession() as session:
        async with session.post(entry["real_webhook"], json=payload) as resp:
            if resp.status >= 400:
                raise HTTPException(status_code=resp.status, detail="Discord rejected the request")

    return {"status": "delivered"}