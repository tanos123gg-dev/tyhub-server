import os, random, sqlite3, time, shutil, uuid, re
from datetime import datetime, timedelta
from pathlib import Path
from email.mime.text import MIMEText
from email.utils import formataddr
import smtplib

from fastapi import FastAPI, UploadFile, File, Form, HTTPException, Depends, Query, Request
from fastapi.responses import FileResponse, StreamingResponse
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, EmailStr
from passlib.hash import pbkdf2_sha256
from jose import jwt, JWTError
from dotenv import load_dotenv

load_dotenv()

APP_DIR = Path("storage"); APP_DIR.mkdir(exist_ok=True)
VID_DIR = APP_DIR / "videos"; VID_DIR.mkdir(exist_ok=True)
AVA_DIR = APP_DIR / "avatars"; AVA_DIR.mkdir(exist_ok=True)
COV_DIR = APP_DIR / "covers"; COV_DIR.mkdir(exist_ok=True)
DB = APP_DIR / "tyhub.db"

SECRET = os.getenv("SECRET", "change-me")
SMTP_HOST = os.getenv("SMTP_HOST", "smtp.gmail.com")
SMTP_PORT = int(os.getenv("SMTP_PORT", 587))
SMTP_USER = os.getenv("SMTP_USER")
SMTP_PASS = os.getenv("SMTP_PASS")
SMTP_FROM_NAME = os.getenv("SMTP_FROM_NAME", "TyHabPassword")

app = FastAPI(title="TyHub API")
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])
security = HTTPBearer()


def db():
    c = sqlite3.connect(DB); c.row_factory = sqlite3.Row; return c


with db() as c:
    c.executescript("""
    CREATE TABLE IF NOT EXISTS users(
        id INTEGER PRIMARY KEY, email TEXT UNIQUE, pwd TEXT, verified INT DEFAULT 0, avatar TEXT);
    CREATE TABLE IF NOT EXISTS codes(
        email TEXT, code TEXT, expires REAL, tries INT DEFAULT 0, PRIMARY KEY(email, code));
    CREATE TABLE IF NOT EXISTS videos(
        id TEXT PRIMARY KEY, title TEXT, owner INTEGER, filename TEXT, created REAL,
        cover TEXT, tags TEXT);
    CREATE TABLE IF NOT EXISTS likes(
        video_id TEXT, user_id INTEGER, PRIMARY KEY(video_id, user_id));
    CREATE TABLE IF NOT EXISTS comments(
        id INTEGER PRIMARY KEY AUTOINCREMENT, video_id TEXT, user_id INTEGER, text TEXT, created REAL);
    CREATE TABLE IF NOT EXISTS subs(
        channel_id INTEGER, subscriber_id INTEGER, PRIMARY KEY(channel_id, subscriber_id));
    CREATE TABLE IF NOT EXISTS notifs(
        id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER, text TEXT, created REAL, seen INT DEFAULT 0);
    """)
    for sql in [
        "ALTER TABLE users ADD COLUMN avatar TEXT",
        "ALTER TABLE videos ADD COLUMN cover TEXT",
        "ALTER TABLE videos ADD COLUMN tags TEXT",
    ]:
        try:
            c.execute(sql)
        except Exception:
            pass


def send_code(email: str, code: str):
    if not SMTP_USER or not SMTP_PASS:
        print(f"[DEV] Код для {email}: {code}", flush=True)
        return
    msg = MIMEText(f"Ваш код подтверждения TyHub: {code}\nКод действует 10 минут.")
    msg["Subject"] = "TyHub — код подтверждения"
    msg["From"] = formataddr((SMTP_FROM_NAME, SMTP_USER))
    msg["To"] = email
    try:
        with smtplib.SMTP(SMTP_HOST, SMTP_PORT) as s:
            s.starttls(); s.login(SMTP_USER, SMTP_PASS); s.send_message(msg)
        print(f"[MAIL] Код {code} отправлен на {email}", flush=True)
    except Exception as e:
        print(f"[MAIL ERROR] {e}", flush=True)


def notify(user_id: int, text: str):
    if not user_id:
        return
    with db() as c:
        c.execute("INSERT INTO notifs(user_id,text,created) VALUES(?,?,?)",
                  (user_id, text, time.time()))


class RegIn(BaseModel):
    email: EmailStr; password: str

@app.post("/register")
def register(d: RegIn):
    if len(d.password) < 6:
        raise HTTPException(400, "Пароль минимум 6 символов")
    with db() as c:
        if c.execute("SELECT 1 FROM users WHERE email=?", (d.email,)).fetchone():
            raise HTTPException(400, "Email уже зарегистрирован")
        c.execute("INSERT INTO users(email,pwd) VALUES(?,?)",
                  (d.email, pbkdf2_sha256.hash(d.password)))
        code = f"{random.randint(0, 999):03d}"
        c.execute("DELETE FROM codes WHERE email=?", (d.email,))
        c.execute("INSERT INTO codes VALUES(?,?,?,0)", (d.email, code, time.time() + 600))
    send_code(d.email, code)
    return {"ok": True}


class VerifyIn(BaseModel):
    email: EmailStr; code: str

@app.post("/verify")
def verify(d: VerifyIn):
    with db() as c:
        row = c.execute("SELECT code,expires,tries FROM codes WHERE email=? AND code=?",
                        (d.email, d.code)).fetchone()
        if not row:
            c.execute("UPDATE codes SET tries=tries+1 WHERE email=?", (d.email,))
            raise HTTPException(400, "Неверный код")
        if row["tries"] > 5:
            raise HTTPException(429, "Слишком много попыток")
        if row["expires"] < time.time():
            raise HTTPException(400, "Код истёк")
        c.execute("UPDATE users SET verified=1 WHERE email=?", (d.email,))
        c.execute("DELETE FROM codes WHERE email=?", (d.email,))
    return {"ok": True}


class LoginIn(BaseModel):
    email: EmailStr; password: str

@app.post("/login")
def login(d: LoginIn):
    with db() as c:
        u = c.execute("SELECT * FROM users WHERE email=?", (d.email,)).fetchone()
    if not u or not pbkdf2_sha256.verify(d.password, u["pwd"]):
        raise HTTPException(401, "Неверный email или пароль")
    if not u["verified"]:
        raise HTTPException(403, "Email не подтверждён")
    tok = jwt.encode({"uid": u["id"], "exp": datetime.utcnow() + timedelta(days=7)},
                     SECRET, algorithm="HS256")
    return {"token": tok, "uid": u["id"]}


def cur_user(cred: HTTPAuthorizationCredentials = Depends(security)):
    try:
        p = jwt.decode(cred.credentials, SECRET, algorithms=["HS256"])
        return p["uid"]
    except JWTError:
        raise HTTPException(401, "Токен недействителен")


@app.get("/me")
def me(uid: int = Depends(cur_user)):
    with db() as c:
        u = c.execute("SELECT id,email,avatar FROM users WHERE id=?", (uid,)).fetchone()
    return dict(u) if u else {}


@app.post("/upload")
def upload(title: str = Form(...), tags: str = Form(default=""),
           file: UploadFile = File(...), uid: int = Depends(cur_user)):
    title = title.strip()
    if not title:
        raise HTTPException(400, "Название не может быть пустым")
    vid = uuid.uuid4().hex
    ext = Path(file.filename).suffix.lower() or ".mp4"
    if ext not in (".mp4", ".mov", ".webm", ".mkv"):
        raise HTTPException(400, "Формат не поддерживается")
    dest = VID_DIR / f"{vid}{ext}"
    with dest.open("wb") as f:
        shutil.copyfileobj(file.file, f)
    clean_tags = ",".join([t.strip().lstrip("#").lower() for t in tags.split(",") if t.strip()])
    with db() as c:
        c.execute("INSERT INTO videos(id,title,owner,filename,created,tags) VALUES(?,?,?,?,?,?)",
                  (vid, title, uid, dest.name, time.time(), clean_tags))
    return {"id": vid}


@app.post("/video/{vid}/cover")
def upload_cover(vid: str, file: UploadFile = File(...), uid: int = Depends(cur_user)):
    with db() as c:
        r = c.execute("SELECT owner FROM videos WHERE id=?", (vid,)).fetchone()
        if not r:
            raise HTTPException(404)
        if r["owner"] != uid:
            raise HTTPException(403, "Это не ваше видео")
    ext = Path(file.filename).suffix.lower() or ".jpg"
    if ext not in (".png", ".jpg", ".jpeg", ".webp", ".gif"):
        raise HTTPException(400, "Только изображения")
    name = f"{vid}{ext}"
    dest = COV_DIR / name
    with dest.open("wb") as f:
        shutil.copyfileobj(file.file, f)
    with db() as c:
        c.execute("UPDATE videos SET cover=? WHERE id=?", (name, vid))
    return {"cover": name}


@app.get("/cover/{name}")
def get_cover(name: str):
    p = COV_DIR / name
    if not p.exists():
        raise HTTPException(404)
    return FileResponse(p)


@app.get("/videos")
def list_videos(q: str = Query(default=""), tag: str = Query(default=""),
                mine: int = Query(default=0), subs: int = Query(default=0),
                sort: str = Query(default="new"), uid: int = Depends(cur_user)):
    like = f"%{q.strip()}%"
    tagq = f"%{tag.strip().lower()}%"
    with db() as c:
        sql = """
            SELECT v.id, v.title, v.created, v.owner, u.email, u.avatar, v.cover, v.tags,
                   (SELECT COUNT(*) FROM likes WHERE video_id=v.id) AS likes,
                   (SELECT COUNT(*) FROM comments WHERE video_id=v.id) AS comments,
                   (SELECT COUNT(*) FROM subs WHERE channel_id=v.owner) AS subs_count,
                   EXISTS(SELECT 1 FROM subs WHERE channel_id=v.owner AND subscriber_id=?) AS subscribed
            FROM videos v JOIN users u ON u.id=v.owner
            WHERE (v.title LIKE ? OR u.email LIKE ? OR IFNULL(v.tags,'') LIKE ?)
        """
        params = [uid, like, like, tagq]
        if tag:
            sql += " AND IFNULL(v.tags,'') LIKE ?"; params.append(tagq)
        if mine:
            sql += " AND v.owner = ?"; params.append(uid)
        if subs:
            sql += " AND v.owner IN (SELECT channel_id FROM subs WHERE subscriber_id=?)"; params.append(uid)
        if sort == "top":
            sql += " ORDER BY likes DESC, v.created DESC"
        else:
            sql += " ORDER BY v.created DESC"
        rows = c.execute(sql, params).fetchall()
    return [dict(r) for r in rows]


@app.get("/video/{vid}")
def get_video(vid: str, request: Request):
    with db() as c:
        r = c.execute("SELECT filename FROM videos WHERE id=?", (vid,)).fetchone()
    if not r:
        raise HTTPException(404)
    path = VID_DIR / r["filename"]
    if not path.exists():
        raise HTTPException(404)
    file_size = path.stat().st_size
    range_header = request.headers.get("range")
    if range_header:
        m = re.match(r"bytes=(\d+)-(\d*)", range_header)
        start = int(m.group(1))
        end = int(m.group(2)) if m.group(2) else file_size - 1
        end = min(end, file_size - 1)
        chunk_size = end - start + 1

        def iterfile():
            with open(path, "rb") as f:
                f.seek(start)
                remaining = chunk_size
                while remaining > 0:
                    data = f.read(min(1024 * 512, remaining))
                    if not data:
                        break
                    remaining -= len(data)
                    yield data

        headers = {
            "Content-Range": f"bytes {start}-{end}/{file_size}",
            "Accept-Ranges": "bytes",
            "Content-Length": str(chunk_size),
        }
        return StreamingResponse(iterfile(), status_code=206, media_type="video/mp4", headers=headers)
    return FileResponse(path, media_type="video/mp4", headers={"Accept-Ranges": "bytes"})


@app.post("/video/{vid}/like")
def toggle_like(vid: str, uid: int = Depends(cur_user)):
    with db() as c:
        v = c.execute("SELECT owner,title FROM videos WHERE id=?", (vid,)).fetchone()
        if not v:
            raise HTTPException(404)
        ex = c.execute("SELECT 1 FROM likes WHERE video_id=? AND user_id=?", (vid, uid)).fetchone()
        if ex:
            c.execute("DELETE FROM likes WHERE video_id=? AND user_id=?", (vid, uid))
            liked = False
        else:
            c.execute("INSERT INTO likes VALUES(?,?)", (vid, uid))
            liked = True
            if v["owner"] != uid:
                notify(v["owner"], f"👍 Ваше видео «{v['title']}» лайкнули")
        cnt = c.execute("SELECT COUNT(*) FROM likes WHERE video_id=?", (vid,)).fetchone()[0]
    return {"liked": liked, "count": cnt}


@app.get("/video/{vid}/comments")
def get_comments(vid: str, uid: int = Depends(cur_user)):
    with db() as c:
        rows = c.execute("""
            SELECT cm.id, cm.text, cm.created, cm.user_id, u.email, u.avatar
            FROM comments cm JOIN users u ON u.id=cm.user_id
            WHERE cm.video_id=? ORDER BY cm.created ASC
        """, (vid,)).fetchall()
    return [dict(r, mine=(r["user_id"] == uid)) for r in rows]


class CommentIn(BaseModel):
    text: str

@app.post("/video/{vid}/comments")
def add_comment(vid: str, d: CommentIn, uid: int = Depends(cur_user)):
    if not d.text.strip():
        raise HTTPException(400, "Пустой комментарий")
    with db() as c:
        v = c.execute("SELECT owner,title FROM videos WHERE id=?", (vid,)).fetchone()
        c.execute("INSERT INTO comments(video_id,user_id,text,created) VALUES(?,?,?,?)",
                  (vid, uid, d.text.strip(), time.time()))
        if v and v["owner"] != uid:
            notify(v["owner"], f"💬 Новый комментарий под «{v['title']}»")
    return {"ok": True}


@app.delete("/comment/{cid}")
def delete_comment(cid: int, uid: int = Depends(cur_user)):
    with db() as c:
        r = c.execute("SELECT user_id FROM comments WHERE id=?", (cid,)).fetchone()
        if not r:
            raise HTTPException(404)
        if r["user_id"] != uid:
            raise HTTPException(403)
        c.execute("DELETE FROM comments WHERE id=?", (cid,))
    return {"ok": True}


@app.delete("/video/{vid}")
def delete_video(vid: str, uid: int = Depends(cur_user)):
    with db() as c:
        r = c.execute("SELECT owner,filename,cover FROM videos WHERE id=?", (vid,)).fetchone()
        if not r:
            raise HTTPException(404)
        if r["owner"] != uid:
            raise HTTPException(403)
        c.execute("DELETE FROM videos WHERE id=?", (vid,))
        c.execute("DELETE FROM likes WHERE video_id=?", (vid,))
        c.execute("DELETE FROM comments WHERE video_id=?", (vid,))
    f = VID_DIR / r["filename"]
    if f.exists():
        f.unlink()
    if r["cover"]:
        cf = COV_DIR / r["cover"]
        if cf.exists():
            cf.unlink()
    return {"ok": True}


@app.post("/avatar")
def upload_avatar(file: UploadFile = File(...), uid: int = Depends(cur_user)):
    ext = Path(file.filename).suffix.lower() or ".png"
    if ext not in (".png", ".jpg", ".jpeg", ".webp", ".gif"):
        raise HTTPException(400, "Только изображения")
    name = f"{uid}_{uuid.uuid4().hex}{ext}"
    dest = AVA_DIR / name
    with dest.open("wb") as f:
        shutil.copyfileobj(file.file, f)
    with db() as c:
        old = c.execute("SELECT avatar FROM users WHERE id=?", (uid,)).fetchone()
        c.execute("UPDATE users SET avatar=? WHERE id=?", (name, uid))
    if old and old["avatar"]:
        of = AVA_DIR / old["avatar"]
        if of.exists():
            of.unlink()
    return {"avatar": name}


@app.get("/avatar/{name}")
def get_avatar(name: str):
    p = AVA_DIR / name
    if not p.exists():
        raise HTTPException(404)
    return FileResponse(p)


@app.post("/channel/{channel_id}/subscribe")
def toggle_sub(channel_id: int, uid: int = Depends(cur_user)):
    if channel_id == uid:
        raise HTTPException(400, "Нельзя подписаться на себя")
    with db() as c:
        ex = c.execute("SELECT 1 FROM subs WHERE channel_id=? AND subscriber_id=?",
                       (channel_id, uid)).fetchone()
        if ex:
            c.execute("DELETE FROM subs WHERE channel_id=? AND subscriber_id=?", (channel_id, uid))
            sub = False
        else:
            c.execute("INSERT INTO subs VALUES(?,?)", (channel_id, uid))
            sub = True
            notify(channel_id, "👤 У вас новый подписчик")
        cnt = c.execute("SELECT COUNT(*) FROM subs WHERE channel_id=?", (channel_id,)).fetchone()[0]
    return {"subscribed": sub, "count": cnt}


@app.get("/notifs")
def get_notifs(uid: int = Depends(cur_user)):
    with db() as c:
        rows = c.execute("SELECT id,text,created,seen FROM notifs WHERE user_id=? ORDER BY created DESC LIMIT 50",
                         (uid,)).fetchall()
        unread = c.execute("SELECT COUNT(*) FROM notifs WHERE user_id=? AND seen=0", (uid,)).fetchone()[0]
    return {"items": [dict(r) for r in rows], "unread": unread}


@app.post("/notifs/read")
def read_notifs(uid: int = Depends(cur_user)):
    with db() as c:
        c.execute("UPDATE notifs SET seen=1 WHERE user_id=?", (uid,))
    return {"ok": True}


@app.get("/")
def root():
    return {"service": "TyHub", "status": "ok"}