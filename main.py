
from fastapi import FastAPI, Request, HTTPException, Header
from fastapi.responses import JSONResponse, PlainTextResponse
from pydantic import BaseModel, Field
import hmac, hashlib, os, json, time, uuid, sqlite3
from datetime import datetime

DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:////data/app.db").replace("sqlite:///", "")
WEBHOOK_SECRET = os.getenv("WEBHOOK_SECRET")

app = FastAPI()

def get_db():
    return sqlite3.connect(DATABASE_URL)

conn = get_db()
conn.execute("""
CREATE TABLE IF NOT EXISTS messages (
 message_id TEXT PRIMARY KEY,
 from_msisdn TEXT NOT NULL,
 to_msisdn TEXT NOT NULL,
 ts TEXT NOT NULL,
 text TEXT,
 created_at TEXT NOT NULL
);
""")
conn.commit()
conn.close()

class WebhookSchema(BaseModel):
    message_id: str
    from_: str = Field(..., alias="from")
    to: str
    ts: str
    text: str | None = None

@app.middleware("http")
async def log_requests(request: Request, call_next):
    start = time.time()
    response = await call_next(request)
    latency = (time.time() - start) * 1000
    log = {
        "ts": datetime.utcnow().isoformat(),
        "level": "info",
        "request_id": str(uuid.uuid4()),
        "method": request.method,
        "path": request.url.path,
        "status": response.status_code,
        "latency_ms": round(latency, 2)
    }
    print(json.dumps(log))
    return response

@app.get("/health/live")
def live():
    return {"status": "live"}

@app.get("/health/ready")
def ready():
    if not WEBHOOK_SECRET:
        raise HTTPException(status_code=503, detail="secret missing")
    try:
        conn = get_db()
        conn.execute("SELECT 1 FROM messages limit 1")
        return {"status": "ready"}
    except:
        raise HTTPException(status_code=503, detail="db not ready")

@app.post("/webhook")
async def webhook(request: Request, X_Signature: str | None = Header(None)):
    if not WEBHOOK_SECRET:
        raise HTTPException(status_code=503, detail="secret not configured")

    raw = await request.body()
    expected = hmac.new(WEBHOOK_SECRET.encode(), raw, hashlib.sha256).hexdigest()

    if not X_Signature or X_Signature != expected:
        raise HTTPException(status_code=401, detail="invalid signature")

    data = json.loads(raw)
    payload = WebhookSchema(**data)

    conn = get_db()
    try:
        conn.execute(
            "INSERT INTO messages VALUES (?,?,?,?,?,?)",
            (
                payload.message_id,
                payload.from_,
                payload.to,
                payload.ts,
                payload.text,
                datetime.utcnow().isoformat()
            )
        )
        conn.commit()
    except sqlite3.IntegrityError:
        return {"status": "ok"}

    return {"status": "ok"}

@app.get("/messages")
def messages(limit: int = 50, offset: int = 0, from_: str | None = None, since: str | None = None, q: str | None = None):
    query = "SELECT * FROM messages WHERE 1=1"
    params = []

    if from_:
        query += " AND from_msisdn=?"
        params.append(from_)

    if since:
        query += " AND ts>=?"
        params.append(since)

    if q:
        query += " AND text LIKE ?"
        params.append(f"%{q}%")

    conn = get_db()
    cur = conn.cursor()
    cur.execute(query, params)
    rows = cur.fetchall()
    total = len(rows)

    query += " ORDER BY ts ASC LIMIT ? OFFSET ?"
    params.extend([limit, offset])
    cur.execute(query, params)
    rows = cur.fetchall()

    data = [
        {
            "message_id": r[0],
            "from": r[1],
            "to": r[2],
            "ts": r[3],
            "text": r[4]
        } for r in rows
    ]

    return {"data": data, "total": total, "limit": limit, "offset": offset}

@app.get("/stats")
def stats():
    conn = get_db()
    cur = conn.cursor()

    cur.execute("SELECT COUNT(*) FROM messages")
    total = cur.fetchone()[0]

    cur.execute("SELECT COUNT(DISTINCT from_msisdn) FROM messages")
    senders = cur.fetchone()[0]

    cur.execute("SELECT from_msisdn, COUNT(*) FROM messages GROUP BY from_msisdn ORDER BY COUNT(*) DESC LIMIT 10")
    top = [{"from": r[0], "count": r[1]} for r in cur.fetchall()]

    cur.execute("SELECT MIN(ts), MAX(ts) FROM messages")
    first, last = cur.fetchone()

    return {
        "total_messages": total,
        "senders_count": senders,
        "messages_per_sender": top,
        "first_message_ts": first,
        "last_message_ts": last
    }

@app.get("/metrics")
def metrics():
    return PlainTextResponse("http_requests_total 1\nwebhook_requests_total 1")
