#!/usr/bin/env python3
"""
Telegram WebApp CRM Backend
===========================

Features:
- FastAPI backend
- Secure Telegram WebApp initData verification
- SQLite storage with aiosqlite
- User profile, settings, activity, group history, warnings
- Admin CRM search/update/export
- Serves static Mini App frontend

Security:
- BOT_TOKEN is used only on the backend.
- Frontend sends Telegram.WebApp.initData to backend.
- Backend validates HMAC before trusting profile data.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import time
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl

import aiosqlite
from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

load_dotenv()

BASE_DIR = Path(__file__).resolve().parent
STATIC_DIR = BASE_DIR / "static"
DATA_DIR = BASE_DIR / "data"
DATA_DIR.mkdir(exist_ok=True)

BOT_TOKEN = os.getenv("BOT_TOKEN", "").strip()
DATABASE_PATH = os.getenv("DATABASE_PATH", str(DATA_DIR / "telegram_webapp.sqlite3"))
MAX_AUTH_AGE_SECONDS = int(os.getenv("MAX_AUTH_AGE_SECONDS", "86400"))
ADMIN_IDS = {
    int(item.strip())
    for item in os.getenv("ADMIN_IDS", "").replace(";", ",").split(",")
    if item.strip().isdigit()
}


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def json_dumps(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def json_loads(value: str | None, default: Any) -> Any:
    if not value:
        return default
    try:
        return json.loads(value)
    except Exception:
        return default


class TelegramAuthRequest(BaseModel):
    init_data: str = Field(..., min_length=1)


class SettingsRequest(BaseModel):
    init_data: str = Field(..., min_length=1)
    settings: dict[str, Any]


class AdminSearchRequest(BaseModel):
    init_data: str = Field(..., min_length=1)
    telegram_id: int


class AdminUpdateRequest(BaseModel):
    init_data: str = Field(..., min_length=1)
    telegram_id: int
    admin_note: str = ""
    label: str = "Normal"


class AdminToggleRequest(BaseModel):
    init_data: str = Field(..., min_length=1)
    telegram_id: int


class AdminExportRequest(BaseModel):
    init_data: str = Field(..., min_length=1)


def parse_init_data(init_data: str) -> dict[str, str]:
    parsed = dict(parse_qsl(init_data, keep_blank_values=True))
    if not parsed:
        raise HTTPException(status_code=401, detail="Empty Telegram initData")
    return parsed


def verify_telegram_init_data(init_data: str) -> dict[str, Any]:
    """
    Verify Telegram Mini App initData.

    Telegram WebApp validation:
    1. Parse initData query-string.
    2. Remove hash.
    3. Sort remaining key=value pairs alphabetically.
    4. secret_key = HMAC_SHA256(key="WebAppData", msg=BOT_TOKEN)
    5. calculated_hash = HMAC_SHA256(key=secret_key, msg=data_check_string)
    6. compare with received hash.
    """
    if not BOT_TOKEN:
        raise HTTPException(status_code=500, detail="BOT_TOKEN is missing on backend")

    parsed = parse_init_data(init_data)
    received_hash = parsed.pop("hash", None)
    parsed.pop("signature", None)  # signature may exist in newer clients; HMAC hash is enough here.

    if not received_hash:
        raise HTTPException(status_code=401, detail="Telegram initData hash is missing")

    data_check_string = "\n".join(f"{key}={value}" for key, value in sorted(parsed.items()))

    secret_key = hmac.new(
        key=b"WebAppData",
        msg=BOT_TOKEN.encode("utf-8"),
        digestmod=hashlib.sha256,
    ).digest()

    calculated_hash = hmac.new(
        key=secret_key,
        msg=data_check_string.encode("utf-8"),
        digestmod=hashlib.sha256,
    ).hexdigest()

    if not hmac.compare_digest(calculated_hash, received_hash):
        raise HTTPException(status_code=401, detail="Invalid Telegram initData hash")

    auth_date_raw = parsed.get("auth_date")
    if auth_date_raw:
        try:
            auth_date = int(auth_date_raw)
        except ValueError:
            raise HTTPException(status_code=401, detail="Invalid auth_date")

        if time.time() - auth_date > MAX_AUTH_AGE_SECONDS:
            raise HTTPException(status_code=401, detail="Telegram initData expired")

    user = json_loads(parsed.get("user"), None)
    if not isinstance(user, dict) or not user.get("id"):
        raise HTTPException(status_code=401, detail="Telegram user is missing")

    return {
        "raw": parsed,
        "user": user,
        "start_param": parsed.get("start_param"),
        "chat": json_loads(parsed.get("chat"), None),
        "chat_type": parsed.get("chat_type"),
        "chat_instance": parsed.get("chat_instance"),
        "auth_date": parsed.get("auth_date"),
    }


async def init_db() -> None:
    async with aiosqlite.connect(DATABASE_PATH) as db:
        await db.execute("PRAGMA journal_mode=WAL")
        await db.execute("PRAGMA foreign_keys=ON")

        await db.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                telegram_id INTEGER PRIMARY KEY,
                first_name TEXT NOT NULL DEFAULT '',
                last_name TEXT NOT NULL DEFAULT '',
                username TEXT NOT NULL DEFAULT '',
                language_code TEXT NOT NULL DEFAULT '',
                photo_url TEXT NOT NULL DEFAULT '',
                is_premium INTEGER NOT NULL DEFAULT 0,
                allows_write_to_pm INTEGER NOT NULL DEFAULT 0,
                start_param TEXT NOT NULL DEFAULT '',
                trust_score INTEGER NOT NULL DEFAULT 92,
                label TEXT NOT NULL DEFAULT 'Normal',
                admin_note TEXT NOT NULL DEFAULT '',
                muted INTEGER NOT NULL DEFAULT 0,
                banned INTEGER NOT NULL DEFAULT 0,
                settings_json TEXT NOT NULL DEFAULT '{}',
                created_at TEXT NOT NULL,
                last_seen TEXT NOT NULL
            )
            """
        )

        await db.execute(
            """
            CREATE TABLE IF NOT EXISTS activities (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                telegram_id INTEGER NOT NULL,
                type TEXT NOT NULL,
                title TEXT NOT NULL,
                detail TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL,
                FOREIGN KEY (telegram_id) REFERENCES users(telegram_id) ON DELETE CASCADE
            )
            """
        )

        await db.execute(
            """
            CREATE TABLE IF NOT EXISTS user_groups (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                telegram_id INTEGER NOT NULL,
                chat_id TEXT NOT NULL,
                title TEXT NOT NULL DEFAULT '',
                chat_type TEXT NOT NULL DEFAULT '',
                role TEXT NOT NULL DEFAULT 'member',
                created_at TEXT NOT NULL,
                UNIQUE(telegram_id, chat_id),
                FOREIGN KEY (telegram_id) REFERENCES users(telegram_id) ON DELETE CASCADE
            )
            """
        )

        await db.execute(
            """
            CREATE TABLE IF NOT EXISTS warnings (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                telegram_id INTEGER NOT NULL,
                reason TEXT NOT NULL,
                created_at TEXT NOT NULL,
                FOREIGN KEY (telegram_id) REFERENCES users(telegram_id) ON DELETE CASCADE
            )
            """
        )

        await db.commit()


async def fetchone(db: aiosqlite.Connection, query: str, params: tuple[Any, ...] = ()) -> aiosqlite.Row | None:
    cursor = await db.execute(query, params)
    return await cursor.fetchone()


async def fetchall(db: aiosqlite.Connection, query: str, params: tuple[Any, ...] = ()) -> list[aiosqlite.Row]:
    cursor = await db.execute(query, params)
    return await cursor.fetchall()


def normalize_settings(settings: dict[str, Any] | None, user_language: str = "") -> dict[str, Any]:
    settings = settings or {}
    language = settings.get("language")
    if language not in {"en", "km"}:
        language = "km" if str(user_language).lower().startswith("km") else "en"

    return {
        "language": language,
        "hide_photo": bool(settings.get("hide_photo", False)),
        "show_telegram_id": bool(settings.get("show_telegram_id", True)),
        "notifications": bool(settings.get("notifications", True)),
        "compact_view": bool(settings.get("compact_view", False)),
    }


async def upsert_user(auth: dict[str, Any]) -> dict[str, Any]:
    user = auth["user"]
    telegram_id = int(user["id"])
    now = utc_now()

    first_name = str(user.get("first_name") or "")
    last_name = str(user.get("last_name") or "")
    username = str(user.get("username") or "")
    language_code = str(user.get("language_code") or "")
    photo_url = str(user.get("photo_url") or "")
    is_premium = 1 if user.get("is_premium") else 0
    allows_write_to_pm = 1 if user.get("allows_write_to_pm") else 0
    start_param = str(auth.get("start_param") or "")

    async with aiosqlite.connect(DATABASE_PATH) as db:
        db.row_factory = aiosqlite.Row

        existing = await fetchone(
            db,
            "SELECT settings_json, created_at FROM users WHERE telegram_id = ?",
            (telegram_id,),
        )

        settings_json = existing["settings_json"] if existing else "{}"
        created_at = existing["created_at"] if existing else now

        await db.execute(
            """
            INSERT INTO users (
                telegram_id, first_name, last_name, username, language_code, photo_url,
                is_premium, allows_write_to_pm, start_param, settings_json, created_at, last_seen
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(telegram_id) DO UPDATE SET
                first_name = excluded.first_name,
                last_name = excluded.last_name,
                username = excluded.username,
                language_code = excluded.language_code,
                photo_url = excluded.photo_url,
                is_premium = excluded.is_premium,
                allows_write_to_pm = excluded.allows_write_to_pm,
                start_param = CASE
                    WHEN excluded.start_param != '' THEN excluded.start_param
                    ELSE users.start_param
                END,
                last_seen = excluded.last_seen
            """,
            (
                telegram_id,
                first_name,
                last_name,
                username,
                language_code,
                photo_url,
                is_premium,
                allows_write_to_pm,
                start_param,
                settings_json,
                created_at,
                now,
            ),
        )

        await db.execute(
            """
            INSERT INTO activities (telegram_id, type, title, detail, created_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (telegram_id, "open", "Opened Mini App", "Telegram WebApp", now),
        )

        chat = auth.get("chat")
        if isinstance(chat, dict) and (chat.get("id") or auth.get("chat_instance")):
            chat_id = str(chat.get("id") or auth.get("chat_instance"))
            title = str(chat.get("title") or "Telegram Chat")
            chat_type = str(auth.get("chat_type") or chat.get("type") or "")
            await db.execute(
                """
                INSERT INTO user_groups (telegram_id, chat_id, title, chat_type, role, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(telegram_id, chat_id) DO UPDATE SET
                    title = excluded.title,
                    chat_type = excluded.chat_type
                """,
                (telegram_id, chat_id, title, chat_type, "member", now),
            )

        await db.commit()

    return await get_user_profile(telegram_id)


async def get_user_profile(telegram_id: int) -> dict[str, Any]:
    async with aiosqlite.connect(DATABASE_PATH) as db:
        db.row_factory = aiosqlite.Row

        user = await fetchone(
            db,
            "SELECT * FROM users WHERE telegram_id = ?",
            (telegram_id,),
        )
        if not user:
            raise HTTPException(status_code=404, detail="User not found")

        activities = await fetchall(
            db,
            """
            SELECT type, title, detail, created_at
            FROM activities
            WHERE telegram_id = ?
            ORDER BY id DESC
            LIMIT 25
            """,
            (telegram_id,),
        )

        groups = await fetchall(
            db,
            """
            SELECT chat_id, title, chat_type, role, created_at
            FROM user_groups
            WHERE telegram_id = ?
            ORDER BY id DESC
            """,
            (telegram_id,),
        )

        warnings = await fetchall(
            db,
            """
            SELECT reason, created_at
            FROM warnings
            WHERE telegram_id = ?
            ORDER BY id DESC
            LIMIT 25
            """,
            (telegram_id,),
        )

    row = dict(user)
    settings = normalize_settings(json_loads(row.get("settings_json"), {}), row.get("language_code", ""))

    return {
        "telegram_id": row["telegram_id"],
        "first_name": row["first_name"],
        "last_name": row["last_name"],
        "username": row["username"],
        "language_code": row["language_code"],
        "photo_url": row["photo_url"],
        "is_premium": bool(row["is_premium"]),
        "allows_write_to_pm": bool(row["allows_write_to_pm"]),
        "start_param": row["start_param"],
        "trust_score": row["trust_score"],
        "label": row["label"],
        "admin_note": row["admin_note"],
        "muted": bool(row["muted"]),
        "banned": bool(row["banned"]),
        "settings": settings,
        "created_at": row["created_at"],
        "last_seen": row["last_seen"],
        "activity": [dict(item) for item in activities],
        "join_history": [],
        "groups": [dict(item) for item in groups],
        "warnings": [dict(item) for item in warnings],
    }


def user_to_webapp_user(profile: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": profile["telegram_id"],
        "first_name": profile["first_name"],
        "last_name": profile["last_name"],
        "username": profile["username"],
        "language_code": profile["language_code"],
        "photo_url": profile["photo_url"],
        "is_premium": profile["is_premium"],
        "allows_write_to_pm": profile["allows_write_to_pm"],
    }


def require_admin(auth: dict[str, Any]) -> int:
    telegram_id = int(auth["user"]["id"])
    if telegram_id not in ADMIN_IDS:
        raise HTTPException(status_code=403, detail="Admin access required")
    return telegram_id


@asynccontextmanager
async def lifespan(app: FastAPI):
    await init_db()
    yield


app = FastAPI(title="Telegram WebApp CRM", version="1.0.0", lifespan=lifespan)
app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")


@app.get("/")
async def root() -> FileResponse:
    return FileResponse(STATIC_DIR / "index.html")


@app.get("/health")
async def health() -> dict[str, Any]:
    return {
        "ok": True,
        "time": utc_now(),
        "bot_token_configured": bool(BOT_TOKEN),
        "admin_count": len(ADMIN_IDS),
    }


@app.post("/api/auth/telegram")
async def auth_telegram(payload: TelegramAuthRequest) -> dict[str, Any]:
    auth = verify_telegram_init_data(payload.init_data)
    profile = await upsert_user(auth)

    settings = profile["settings"]
    is_admin = int(auth["user"]["id"]) in ADMIN_IDS

    return {
        "ok": True,
        "user": user_to_webapp_user(profile),
        "profile": profile,
        "settings": settings,
        "is_admin": is_admin,
    }


@app.post("/api/settings")
async def save_settings(payload: SettingsRequest) -> dict[str, Any]:
    auth = verify_telegram_init_data(payload.init_data)
    telegram_id = int(auth["user"]["id"])

    profile = await upsert_user(auth)
    settings = normalize_settings(payload.settings, profile.get("language_code", ""))

    async with aiosqlite.connect(DATABASE_PATH) as db:
        await db.execute(
            "UPDATE users SET settings_json = ? WHERE telegram_id = ?",
            (json_dumps(settings), telegram_id),
        )
        await db.commit()

    return {"ok": True, "settings": settings}


@app.post("/api/admin/user/search")
async def admin_search_user(payload: AdminSearchRequest) -> dict[str, Any]:
    auth = verify_telegram_init_data(payload.init_data)
    require_admin(auth)
    profile = await get_user_profile(payload.telegram_id)
    return {"ok": True, "profile": profile}


@app.post("/api/admin/user/update")
async def admin_update_user(payload: AdminUpdateRequest) -> dict[str, Any]:
    auth = verify_telegram_init_data(payload.init_data)
    admin_id = require_admin(auth)

    allowed_labels = {"Normal", "VIP", "Trusted", "Suspicious", "Blocked"}
    label = payload.label if payload.label in allowed_labels else "Normal"
    admin_note = payload.admin_note.strip()[:2000]

    async with aiosqlite.connect(DATABASE_PATH) as db:
        cursor = await db.execute(
            """
            UPDATE users
            SET admin_note = ?, label = ?
            WHERE telegram_id = ?
            """,
            (admin_note, label, payload.telegram_id),
        )

        if cursor.rowcount == 0:
            raise HTTPException(status_code=404, detail="User not found")

        await db.execute(
            """
            INSERT INTO activities (telegram_id, type, title, detail, created_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                payload.telegram_id,
                "admin_update",
                "Admin CRM updated",
                f"Updated by {admin_id}",
                utc_now(),
            ),
        )

        await db.commit()

    return {"ok": True, "profile": await get_user_profile(payload.telegram_id)}


@app.post("/api/admin/user/toggle-mute")
async def admin_toggle_mute(payload: AdminToggleRequest) -> dict[str, Any]:
    auth = verify_telegram_init_data(payload.init_data)
    admin_id = require_admin(auth)

    async with aiosqlite.connect(DATABASE_PATH) as db:
        db.row_factory = aiosqlite.Row
        current = await fetchone(
            db,
            "SELECT muted FROM users WHERE telegram_id = ?",
            (payload.telegram_id,),
        )
        if not current:
            raise HTTPException(status_code=404, detail="User not found")

        muted = 0 if int(current["muted"]) else 1

        await db.execute(
            "UPDATE users SET muted = ? WHERE telegram_id = ?",
            (muted, payload.telegram_id),
        )
        await db.execute(
            """
            INSERT INTO activities (telegram_id, type, title, detail, created_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                payload.telegram_id,
                "mute_toggle",
                "Mute status changed",
                f"Muted={bool(muted)} by {admin_id}",
                utc_now(),
            ),
        )
        await db.commit()

    return {"ok": True, "profile": await get_user_profile(payload.telegram_id)}


@app.post("/api/admin/export")
async def admin_export(payload: AdminExportRequest) -> dict[str, Any]:
    auth = verify_telegram_init_data(payload.init_data)
    require_admin(auth)

    async with aiosqlite.connect(DATABASE_PATH) as db:
        db.row_factory = aiosqlite.Row
        rows = await fetchall(
            db,
            """
            SELECT telegram_id, first_name, last_name, username, language_code, is_premium,
                   allows_write_to_pm, start_param, trust_score, label, admin_note,
                   muted, banned, created_at, last_seen
            FROM users
            ORDER BY last_seen DESC
            """
        )

    return {
        "ok": True,
        "exported_at": utc_now(),
        "users": [dict(row) for row in rows],
    }


if __name__ == "__main__":
    import uvicorn

    port = int(os.getenv("PORT", "8000"))
    uvicorn.run("main:app", host="0.0.0.0", port=port, reload=True)
