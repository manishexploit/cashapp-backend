"""
Secure backend storage layer for Access Key authentication, cached $Cashtag profiles,
and lookup history.

- Uses Supabase PostgreSQL (via PostgREST + SUPABASE_SERVICE_ROLE_KEY) when configured
  in .env or environment variables.
- Automatically falls back to a local SQLite database (access_keys.db) when Supabase
  credentials are not yet set, so the entire app works immediately out of the box.
- Never stores plaintext Access Keys in the database — only SHA-256 hashes + short prefixes.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import sqlite3
import threading
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Optional
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlencode
from urllib.request import Request, urlopen

try:
    from curl_cffi import requests as _curl_requests
except ImportError:
    _curl_requests = None

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
KEY_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
VALID_STATUSES = ("active", "inactive", "disabled", "banned", "revoked")


def _load_supabase_proxy() -> Optional[str]:
    """Use SUPABASE_PROXY if set, else CASHAPP_PROXY, else proxy.txt (helps if ISP blocks *.supabase.co)."""
    for env_name in ("SUPABASE_PROXY", "CASHAPP_PROXY"):
        if env_name in os.environ:
            val = os.environ[env_name].strip()
            if val:
                return val
    try:
        with open(os.path.join(BASE_DIR, "proxy.txt"), encoding="utf-8-sig") as f:
            return f.read().strip() or None
    except FileNotFoundError:
        return None


def load_dotenv(path: Optional[str] = None) -> None:
    """Load key=value pairs from .env without overriding existing process env vars."""
    env_path = path or os.path.join(BASE_DIR, ".env")
    if not os.path.exists(env_path):
        return
    try:
        with open(env_path, "r", encoding="utf-8-sig") as f:
            for raw_line in f:
                line = raw_line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                k, v = line.split("=", 1)
                k = k.strip()
                v = v.strip().strip('"').strip("'")
                if k and k not in os.environ:
                    os.environ[k] = v
    except OSError:
        pass


load_dotenv()


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def utc_now_iso() -> str:
    return utc_now().isoformat()


def parse_iso_dt(value: Optional[str]) -> Optional[datetime]:
    if not value or not isinstance(value, str):
        return None
    try:
        cleaned = value.strip()
        if cleaned.endswith("Z"):
            cleaned = cleaned[:-1] + "+00:00"
        dt = datetime.fromisoformat(cleaned)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError:
        return None


def hash_access_key(raw_key: str) -> str:
    normalized = raw_key.strip()
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()


def make_key_prefix(raw_key: str) -> str:
    s = raw_key.strip()
    if len(s) <= 8:
        return s[:4] + "****"
    return s[:9] + "****"


def generate_access_key(prefix: str = "CASH") -> str:
    parts = ["".join(secrets.choice(KEY_ALPHABET) for _ in range(4)) for _ in range(3)]
    return f"{prefix}-{'-'.join(parts)}"


def get_admin_secret() -> str:
    load_dotenv()
    secret = os.environ.get("ADMIN_SECRET", "").strip()
    return secret or "change-me-admin-secret"


def _evaluate_key_record(
    rec: Optional[dict[str, Any]],
    device_id: Optional[str] = None,
) -> tuple[bool, str, str]:
    """Return (valid, status_code, human_message) for a DB key row."""
    if not rec:
        return False, "invalid", "Invalid access key. Please check your key and try again."

    status = str(rec.get("status") or "inactive").lower()
    ban_reason = str(rec.get("ban_reason") or "").strip()
    if status == "banned":
        if ban_reason:
            return False, "banned", f"Access key banned: {ban_reason}. Contact @cyber_manish_net on Telegram."
        return False, "banned", "This access key has been banned. Contact @cyber_manish_net on Telegram."
    if status == "disabled":
        return False, "disabled", "This access key has been disabled. Contact @cyber_manish_net on Telegram."
    if status == "revoked":
        return False, "revoked", "This access key has been revoked. Contact @cyber_manish_net on Telegram."
    if status != "active":
        return False, "inactive", "This access key is currently disabled."

    expires_at = parse_iso_dt(rec.get("expires_at"))
    if expires_at is not None and expires_at <= utc_now():
        return False, "expired", "This access key has expired. Please renew your access."

    # Strict 1-device lock: once bound to a device, reject any other device until admin resets it
    max_devices = int(rec.get("max_devices") or 1)
    bound_device = str(rec.get("last_device_id") or "").strip()
    clean_device = str(device_id or "").strip()[:120]
    if max_devices <= 1:
        if not clean_device:
            return False, "device_locked", "Device verification failed. Please reopen the app and try again."
        if bound_device and bound_device != clean_device:
            return (
                False,
                "device_locked",
                "This access key is already used on another device. Each key works on 1 device only. Contact @cyber_manish_net on Telegram.",
            )

    return True, "active", "Access key verified."


def _format_public_key_info(rec: dict[str, Any]) -> dict[str, Any]:
    expires_dt = parse_iso_dt(rec.get("expires_at"))
    is_expired = bool(expires_dt is not None and expires_dt <= utc_now())
    return {
        "id": rec.get("id"),
        "keyPrefix": rec.get("key_prefix"),
        "label": rec.get("label") or "",
        "ownerName": rec.get("owner_name") or "",
        "ownerContact": rec.get("owner_contact") or "",
        "status": rec.get("status") or "inactive",
        "banReason": rec.get("ban_reason") or "",
        "isExpired": is_expired,
        "expiresAt": rec.get("expires_at"),
        "maxDevices": rec.get("max_devices") or 1,
        "lastDeviceId": rec.get("last_device_id"),
        "lastUsedAt": rec.get("last_used_at"),
        "usageCount": rec.get("usage_count") or 0,
        "createdAt": rec.get("created_at"),
    }


def _compute_expires_at(expires_in_days: Optional[Any], expires_at_str: Optional[str]) -> Optional[str]:
    if expires_at_str and isinstance(expires_at_str, str) and expires_at_str.strip():
        parsed = parse_iso_dt(expires_at_str.strip())
        if parsed is None:
            raise ValueError("Invalid expiresAt timestamp. Use ISO-8601 format (e.g. 2026-12-31T23:59:59Z).")
        return parsed.isoformat()
    if expires_in_days is not None and str(expires_in_days).strip() != "":
        days = float(expires_in_days)
        if days <= 0:
            raise ValueError("expiresInDays must be greater than 0.")
        return (utc_now() + timedelta(days=days)).isoformat()
    return None


class SupabaseStore:
    """Supabase PostgreSQL store over PostgREST using SUPABASE_SERVICE_ROLE_KEY."""

    backend_name = "supabase_postgres"

    def __init__(self, url: str, service_role_key: str) -> None:
        self.base_url = url.rstrip("/") + "/rest/v1"
        self.service_role_key = service_role_key.strip()
        self._tls = threading.local()

    def _get_http_session(self):
        sess = getattr(self._tls, "session", None)
        if sess is None and _curl_requests is not None:
            sess = _curl_requests.Session()
            self._tls.session = sess
        return sess

    def _request(
        self,
        method: str,
        path: str,
        params: Optional[dict[str, str]] = None,
        body: Optional[Any] = None,
        prefer: Optional[str] = "return=representation",
    ) -> Any:
        url = f"{self.base_url}/{path.lstrip('/')}"
        if params:
            url = f"{url}?{urlencode(params)}"
        headers = {
            "apikey": self.service_role_key,
            "Authorization": f"Bearer {self.service_role_key}",
            "Accept": "application/json",
        }
        if body is not None:
            headers["Content-Type"] = "application/json"
        if prefer:
            headers["Prefer"] = prefer

        proxy = _load_supabase_proxy()
        sess = self._get_http_session()
        if sess is not None:
            proxies = {"http": proxy, "https": proxy} if proxy else None
            payload_bytes = json.dumps(body).encode("utf-8") if body is not None else None
            last_exc: Optional[Exception] = None
            resp = None
            for attempt in range(3):
                try:
                    resp = sess.request(
                        method,
                        url,
                        headers=headers,
                        data=payload_bytes,
                        proxies=proxies,
                        timeout=12,
                    )
                    if resp.status_code in (502, 503, 504) and attempt < 2:
                        self._tls.session = _curl_requests.Session()
                        sess = self._tls.session
                        continue
                    break
                except Exception as exc:
                    last_exc = exc
                    self._tls.session = _curl_requests.Session()
                    sess = self._tls.session
                    if attempt == 2:
                        raise RuntimeError(f"Supabase connection error: {exc}") from exc
            if resp is None:
                raise RuntimeError(f"Supabase connection error: {last_exc}")
            if resp.status_code >= 400:
                if "PGRST205" in resp.text:
                    raise RuntimeError(
                        "Supabase tables are not created yet. Run supabase/schema.sql in your Supabase SQL Editor."
                    )
                raise RuntimeError(f"Supabase HTTP {resp.status_code}: {resp.text}")
            raw = resp.text.strip()
            return json.loads(raw) if raw else None

        data = json.dumps(body).encode("utf-8") if body is not None else None
        req = Request(url, data=data, headers=headers, method=method)
        try:
            with urlopen(req, timeout=12) as resp:
                raw = resp.read().decode("utf-8").strip()
                if not raw:
                    return None
                return json.loads(raw)
        except HTTPError as exc:
            err_body = exc.read().decode("utf-8", errors="replace")
            if "PGRST205" in err_body:
                raise RuntimeError(
                    "Supabase tables are not created yet. Run supabase/schema.sql in your Supabase SQL Editor."
                ) from exc
            raise RuntimeError(f"Supabase HTTP {exc.code}: {err_body}") from exc
        except URLError as exc:
            raise RuntimeError(f"Supabase connection error: {exc.reason}") from exc

    def _find_by_hash(self, key_hash: str) -> Optional[dict[str, Any]]:
        rows = self._request(
            "GET",
            "access_keys",
            params={"key_hash": f"eq.{key_hash}", "limit": "1"},
            prefer=None,
        )
        return rows[0] if isinstance(rows, list) and rows else None

    def create_key(
        self,
        label: str = "",
        owner_name: str = "",
        owner_contact: str = "",
        expires_in_days: Optional[Any] = None,
        expires_at: Optional[str] = None,
        max_devices: int = 1,
        custom_key: Optional[str] = None,
    ) -> dict[str, Any]:
        raw_key = (custom_key or "").strip() or generate_access_key()
        if len(raw_key) < 6:
            raise ValueError("Access key must be at least 6 characters.")
        exp_iso = _compute_expires_at(expires_in_days, expires_at)
        payload = {
            "key_hash": hash_access_key(raw_key),
            "key_prefix": make_key_prefix(raw_key),
            "label": label.strip(),
            "owner_name": owner_name.strip(),
            "owner_contact": owner_contact.strip(),
            "status": "active",
            "expires_at": exp_iso,
            "max_devices": max(1, int(max_devices or 1)),
        }
        rows = self._request("POST", "access_keys", body=payload)
        rec = rows[0] if isinstance(rows, list) and rows else payload
        return {"accessKey": raw_key, "record": _format_public_key_info(rec)}

    def verify_key(self, raw_key: str, device_id: Optional[str] = None) -> dict[str, Any]:
        cleaned = (raw_key or "").strip()
        if not cleaned:
            return {"valid": False, "status": "invalid", "message": "Please enter your access key."}
        rec = self._find_by_hash(hash_access_key(cleaned))
        valid, status, message = _evaluate_key_record(rec, device_id=device_id)
        if not valid or not rec:
            return {"valid": False, "status": status, "message": message}

        now_iso = utc_now_iso()
        new_count = int(rec.get("usage_count") or 0) + 1
        bound_device = str(rec.get("last_device_id") or "").strip()
        clean_dev = str(device_id or "").strip()[:120]
        final_dev = bound_device or clean_dev or None
        patch: dict[str, Any] = {
            "last_used_at": now_iso,
            "usage_count": new_count,
        }
        if final_dev:
            patch["last_device_id"] = final_dev
        rec["last_used_at"] = now_iso
        rec["last_device_id"] = final_dev
        rec["usage_count"] = new_count

        # Update usage stats asynchronously so /api/auth/verify responds in a single round-trip
        key_id = rec["id"]

        def _patch_usage():
            try:
                self._request(
                    "PATCH",
                    "access_keys",
                    params={"id": f"eq.{key_id}"},
                    body=patch,
                    prefer="return=minimal",
                )
            except Exception:
                pass

        threading.Thread(target=_patch_usage, daemon=True).start()

        return {
            "valid": True,
            "status": "active",
            "message": message,
            "keyInfo": _format_public_key_info(rec),
        }

    def resolve_key_id(self, raw_key: Optional[str]) -> Optional[str]:
        if not raw_key or not raw_key.strip():
            return None
        try:
            rec = self._find_by_hash(hash_access_key(raw_key.strip()))
            return str(rec["id"]) if rec and rec.get("id") else None
        except Exception:
            return None

    def list_keys(self, limit: int = 200) -> list[dict[str, Any]]:
        rows = self._request(
            "GET",
            "access_keys",
            params={"order": "created_at.desc", "limit": str(limit)},
            prefer=None,
        )
        return [_format_public_key_info(r) for r in (rows or [])]

    def update_key(self, key_id: str, updates: dict[str, Any]) -> Optional[dict[str, Any]]:
        patch: dict[str, Any] = {}
        if "status" in updates:
            st = str(updates["status"]).lower().strip()
            if st not in VALID_STATUSES:
                raise ValueError(f"Invalid status. Must be one of: {', '.join(VALID_STATUSES)}")
            patch["status"] = st
            if st == "active" and "banReason" not in updates and "ban_reason" not in updates:
                patch["ban_reason"] = ""
        if "banReason" in updates or "ban_reason" in updates:
            raw_reason = updates.get("banReason", updates.get("ban_reason"))
            patch["ban_reason"] = str(raw_reason or "").strip()[:240]
        if updates.get("resetDevice") or updates.get("reset_device"):
            patch["last_device_id"] = None
        if "label" in updates:
            patch["label"] = str(updates["label"] or "").strip()
        if "ownerName" in updates:
            patch["owner_name"] = str(updates["ownerName"] or "").strip()
        if "ownerContact" in updates:
            patch["owner_contact"] = str(updates["ownerContact"] or "").strip()
        if "expiresAt" in updates or "expiresInDays" in updates:
            if updates.get("expiresAt") is None and updates.get("expiresInDays") is None:
                patch["expires_at"] = None
            else:
                patch["expires_at"] = _compute_expires_at(
                    updates.get("expiresInDays"), updates.get("expiresAt")
                )
        if "maxDevices" in updates and updates["maxDevices"] is not None:
            patch["max_devices"] = max(1, int(updates["maxDevices"]))
        if not patch:
            raise ValueError("No valid fields provided to update.")

        rows = self._request(
            "PATCH",
            "access_keys",
            params={"id": f"eq.{key_id}"},
            body=patch,
        )
        if not rows:
            return None
        return _format_public_key_info(rows[0])

    def delete_key(self, key_id: str) -> bool:
        rows = self._request(
            "DELETE",
            "access_keys",
            params={"id": f"eq.{key_id}"},
        )
        return bool(rows)

    def get_cached_profile(self, clean_tag: str, ttl_seconds: float = 600.0) -> Optional[dict[str, Any]]:
        try:
            rows = self._request(
                "GET",
                "cashtag_profiles",
                params={"cashtag": f"eq.{clean_tag.lower()}", "limit": "1"},
                prefer=None,
            )
            if not rows:
                return None
            row = rows[0]
            updated = parse_iso_dt(row.get("updated_at"))
            if not updated or (utc_now() - updated).total_seconds() > ttl_seconds:
                return None
            return {
                "exists": bool(row.get("exists_flag", True)),
                "cashtag": row.get("formatted_cashtag") or f"${clean_tag}",
                "display_name": row.get("display_name"),
                "pfp_url": row.get("avatar_url"),
                "description": None,
                "url": f"https://cash.app/${clean_tag}",
                "raw_profile": row.get("raw_profile"),
            }
        except Exception:
            return None

    def search_profiles(self, query: str, limit: int = 8) -> list[dict[str, Any]]:
        clean = query.strip().lstrip("$@").lower()
        if not clean:
            return []
        safe = "".join(ch for ch in clean if ch.isalnum() or ch in ("_", " ", "-"))
        if not safe:
            return []
        try:
            rows = self._request(
                "GET",
                "cashtag_profiles",
                params={
                    "exists_flag": "eq.true",
                    "or": f"(cashtag.ilike.*{safe}*,display_name.ilike.*{safe}*)",
                    "order": "updated_at.desc",
                    "limit": str(limit),
                },
                prefer=None,
            )
            out: list[dict[str, Any]] = []
            for row in rows or []:
                out.append(
                    {
                        "exists": True,
                        "cashtag": row.get("formatted_cashtag") or f"${row.get('cashtag', '')}",
                        "display_name": row.get("display_name"),
                        "pfp_url": row.get("avatar_url"),
                        "description": None,
                        "url": f"https://cash.app/${row.get('cashtag', '')}",
                        "raw_profile": row.get("raw_profile"),
                    }
                )
            return out
        except Exception:
            return []

    def list_profiles(self, query: str = "", limit: int = 50) -> list[dict[str, Any]]:
        clean = re.sub(r"[^a-zA-Z0-9_ -]", "", (query or "").strip().lstrip("$@")).lower()[:40]
        params: dict[str, str] = {
            "select": "cashtag,formatted_cashtag,display_name,avatar_url,accent_color,is_verified,is_business,exists_flag,updated_at",
            "order": "updated_at.desc",
            "limit": str(max(1, min(limit, 100))),
        }
        if clean:
            params["or"] = f"(cashtag.ilike.*{clean}*,display_name.ilike.*{clean}*)"
        rows = self._request("GET", "cashtag_profiles", params=params)
        return rows if isinstance(rows, list) else []

    def delete_profile(self, clean_tag: str) -> bool:
        key = (clean_tag or "").strip().lstrip("$@").lower()
        if not key:
            return False
        self._request(
            "DELETE",
            "cashtag_profiles",
            params={"cashtag": f"eq.{key}"},
            prefer="return=minimal",
        )
        return True

    def upsert_profile(self, clean_tag: str, result: dict[str, Any]) -> None:
        raw_profile = result.get("raw_profile")
        avatar_obj = raw_profile.get("avatar") if isinstance(raw_profile, dict) else None
        if not isinstance(avatar_obj, dict):
            avatar_obj = {}
        payload = {
            "cashtag": clean_tag.lower(),
            "formatted_cashtag": result.get("cashtag") or f"${clean_tag}",
            "display_name": result.get("display_name"),
            "avatar_url": result.get("pfp_url"),
            "accent_color": avatar_obj.get("accent_color"),
            "initial": avatar_obj.get("initial"),
            "is_verified": bool(raw_profile.get("is_verified_account")) if isinstance(raw_profile, dict) else False,
            "is_business": bool(raw_profile.get("rate_plan") == "BUSINESS") if isinstance(raw_profile, dict) else False,
            "exists_flag": bool(result.get("exists", False)),
            "raw_profile": raw_profile if isinstance(raw_profile, dict) else None,
            "updated_at": utc_now_iso(),
        }
        try:
            self._request(
                "POST",
                "cashtag_profiles",
                params={"on_conflict": "cashtag"},
                body=payload,
                prefer="resolution=merge-duplicates,return=minimal",
            )
        except Exception:
            pass

    def record_lookup(
        self,
        access_key_id: Optional[str],
        cashtag: str,
        found: bool,
        display_name: Optional[str],
        avatar_url: Optional[str],
        source: str = "live",
    ) -> None:
        payload = {
            "access_key_id": access_key_id,
            "cashtag": cashtag,
            "found": bool(found),
            "display_name": display_name,
            "avatar_url": avatar_url,
            "source": source,
        }
        try:
            self._request("POST", "lookup_history", body=payload, prefer="return=minimal")
        except Exception:
            pass

    def list_history(self, limit: int = 100) -> list[dict[str, Any]]:
        rows = self._request(
            "GET",
            "lookup_history",
            params={"order": "created_at.desc", "limit": str(limit)},
            prefer=None,
        )
        return [
            {
                "id": r.get("id"),
                "accessKeyId": r.get("access_key_id"),
                "cashtag": r.get("cashtag"),
                "found": bool(r.get("found")),
                "displayName": r.get("display_name"),
                "avatarUrl": r.get("avatar_url"),
                "source": r.get("source") or "live",
                "createdAt": r.get("created_at"),
            }
            for r in (rows or [])
        ]


class SQLiteStore:
    """Automatic local SQLite fallback when Supabase credentials are not yet configured."""

    backend_name = "sqlite_local_fallback"

    def __init__(self, db_path: Optional[str] = None) -> None:
        self.db_path = db_path or os.path.join(BASE_DIR, "access_keys.db")
        self._lock = threading.Lock()
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        with self._lock, self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS access_keys (
                    id TEXT PRIMARY KEY,
                    key_hash TEXT NOT NULL UNIQUE,
                    key_prefix TEXT NOT NULL,
                    label TEXT NOT NULL DEFAULT '',
                    owner_name TEXT NOT NULL DEFAULT '',
                    owner_contact TEXT NOT NULL DEFAULT '',
                    status TEXT NOT NULL DEFAULT 'active',
                    ban_reason TEXT NOT NULL DEFAULT '',
                    expires_at TEXT,
                    max_devices INTEGER NOT NULL DEFAULT 1,
                    last_device_id TEXT,
                    last_used_at TEXT,
                    usage_count INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_ak_hash ON access_keys(key_hash);

                CREATE TABLE IF NOT EXISTS cashtag_profiles (
                    cashtag TEXT PRIMARY KEY,
                    formatted_cashtag TEXT NOT NULL,
                    display_name TEXT,
                    avatar_url TEXT,
                    accent_color TEXT,
                    initial TEXT,
                    is_verified INTEGER NOT NULL DEFAULT 0,
                    is_business INTEGER NOT NULL DEFAULT 0,
                    exists_flag INTEGER NOT NULL DEFAULT 1,
                    raw_profile TEXT,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS lookup_history (
                    id TEXT PRIMARY KEY,
                    access_key_id TEXT,
                    cashtag TEXT NOT NULL,
                    found INTEGER NOT NULL DEFAULT 0,
                    display_name TEXT,
                    avatar_url TEXT,
                    source TEXT NOT NULL DEFAULT 'live',
                    created_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_lh_created ON lookup_history(created_at DESC);
                """
            )

    def create_key(
        self,
        label: str = "",
        owner_name: str = "",
        owner_contact: str = "",
        expires_in_days: Optional[Any] = None,
        expires_at: Optional[str] = None,
        max_devices: int = 1,
        custom_key: Optional[str] = None,
    ) -> dict[str, Any]:
        raw_key = (custom_key or "").strip() or generate_access_key()
        if len(raw_key) < 6:
            raise ValueError("Access key must be at least 6 characters.")
        exp_iso = _compute_expires_at(expires_in_days, expires_at)
        now_iso = utc_now_iso()
        key_id = str(uuid.uuid4())
        key_hash = hash_access_key(raw_key)
        key_prefix = make_key_prefix(raw_key)
        max_dev = max(1, int(max_devices or 1))

        with self._lock, self._connect() as conn:
            try:
                conn.execute(
                    """
                    INSERT INTO access_keys (
                        id, key_hash, key_prefix, label, owner_name, owner_contact,
                        status, expires_at, max_devices, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, 'active', ?, ?, ?, ?)
                    """,
                    (
                        key_id,
                        key_hash,
                        key_prefix,
                        label.strip(),
                        owner_name.strip(),
                        owner_contact.strip(),
                        exp_iso,
                        max_dev,
                        now_iso,
                        now_iso,
                    ),
                )
            except sqlite3.IntegrityError as exc:
                raise ValueError("An access key with that value already exists.") from exc
            row = conn.execute("SELECT * FROM access_keys WHERE id = ?", (key_id,)).fetchone()

        return {"accessKey": raw_key, "record": _format_public_key_info(dict(row))}

    def verify_key(self, raw_key: str, device_id: Optional[str] = None) -> dict[str, Any]:
        cleaned = (raw_key or "").strip()
        if not cleaned:
            return {"valid": False, "status": "invalid", "message": "Please enter your access key."}
        key_hash = hash_access_key(cleaned)

        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT * FROM access_keys WHERE key_hash = ?", (key_hash,)).fetchone()
            rec = dict(row) if row else None
            valid, status, message = _evaluate_key_record(rec, device_id=device_id)
            if not valid or not rec:
                return {"valid": False, "status": status, "message": message}

            now_iso = utc_now_iso()
            new_count = int(rec.get("usage_count") or 0) + 1
            bound_device = str(rec.get("last_device_id") or "").strip()
            dev = bound_device or (device_id.strip()[:120] if device_id and device_id.strip() else None)
            conn.execute(
                """
                UPDATE access_keys
                SET last_used_at = ?, last_device_id = ?, usage_count = ?, updated_at = ?
                WHERE id = ?
                """,
                (now_iso, dev, new_count, now_iso, rec["id"]),
            )
            rec["last_used_at"] = now_iso
            rec["last_device_id"] = dev
            rec["usage_count"] = new_count

        return {
            "valid": True,
            "status": "active",
            "message": message,
            "keyInfo": _format_public_key_info(rec),
        }

    def resolve_key_id(self, raw_key: Optional[str]) -> Optional[str]:
        if not raw_key or not raw_key.strip():
            return None
        key_hash = hash_access_key(raw_key.strip())
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT id FROM access_keys WHERE key_hash = ?", (key_hash,)).fetchone()
            return str(row["id"]) if row else None

    def list_keys(self, limit: int = 200) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM access_keys ORDER BY created_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [_format_public_key_info(dict(r)) for r in rows]

    def update_key(self, key_id: str, updates: dict[str, Any]) -> Optional[dict[str, Any]]:
        cols: list[str] = []
        vals: list[Any] = []
        if "status" in updates:
            st = str(updates["status"]).lower().strip()
            if st not in VALID_STATUSES:
                raise ValueError(f"Invalid status. Must be one of: {', '.join(VALID_STATUSES)}")
            cols.append("status = ?")
            vals.append(st)
            if st == "active" and "banReason" not in updates and "ban_reason" not in updates:
                cols.append("ban_reason = ?")
                vals.append("")
        if "banReason" in updates or "ban_reason" in updates:
            raw_reason = updates.get("banReason", updates.get("ban_reason"))
            cols.append("ban_reason = ?")
            vals.append(str(raw_reason or "").strip()[:240])
        if updates.get("resetDevice") or updates.get("reset_device"):
            cols.append("last_device_id = ?")
            vals.append(None)
        if "label" in updates:
            cols.append("label = ?")
            vals.append(str(updates["label"] or "").strip())
        if "ownerName" in updates:
            cols.append("owner_name = ?")
            vals.append(str(updates["ownerName"] or "").strip())
        if "ownerContact" in updates:
            cols.append("owner_contact = ?")
            vals.append(str(updates["ownerContact"] or "").strip())
        if "expiresAt" in updates or "expiresInDays" in updates:
            exp = (
                None
                if updates.get("expiresAt") is None and updates.get("expiresInDays") is None
                else _compute_expires_at(updates.get("expiresInDays"), updates.get("expiresAt"))
            )
            cols.append("expires_at = ?")
            vals.append(exp)
        if "maxDevices" in updates and updates["maxDevices"] is not None:
            cols.append("max_devices = ?")
            vals.append(max(1, int(updates["maxDevices"])))
        if not cols:
            raise ValueError("No valid fields provided to update.")

        cols.append("updated_at = ?")
        vals.append(utc_now_iso())
        vals.append(key_id)

        with self._lock, self._connect() as conn:
            cur = conn.execute(f"UPDATE access_keys SET {', '.join(cols)} WHERE id = ?", vals)
            if cur.rowcount == 0:
                return None
            row = conn.execute("SELECT * FROM access_keys WHERE id = ?", (key_id,)).fetchone()
            return _format_public_key_info(dict(row)) if row else None

    def delete_key(self, key_id: str) -> bool:
        with self._lock, self._connect() as conn:
            cur = conn.execute("DELETE FROM access_keys WHERE id = ?", (key_id,))
            return cur.rowcount > 0

    def get_cached_profile(self, clean_tag: str, ttl_seconds: float = 600.0) -> Optional[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM cashtag_profiles WHERE cashtag = ?",
                (clean_tag.lower(),),
            ).fetchone()
        if not row:
            return None
        updated = parse_iso_dt(row["updated_at"])
        if not updated or (utc_now() - updated).total_seconds() > ttl_seconds:
            return None
        raw_profile = None
        if row["raw_profile"]:
            try:
                raw_profile = json.loads(row["raw_profile"])
            except json.JSONDecodeError:
                raw_profile = None
        return {
            "exists": bool(row["exists_flag"]),
            "cashtag": row["formatted_cashtag"] or f"${clean_tag}",
            "display_name": row["display_name"],
            "pfp_url": row["avatar_url"],
            "description": None,
            "url": f"https://cash.app/${clean_tag}",
            "raw_profile": raw_profile,
        }

    def search_profiles(self, query: str, limit: int = 8) -> list[dict[str, Any]]:
        clean = query.strip().lstrip("$@").lower()
        if not clean:
            return []
        like = f"%{clean}%"
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM cashtag_profiles
                WHERE exists_flag = 1
                  AND (LOWER(cashtag) LIKE ? OR LOWER(COALESCE(display_name, '')) LIKE ?)
                ORDER BY updated_at DESC
                LIMIT ?
                """,
                (like, like, limit),
            ).fetchall()
        out: list[dict[str, Any]] = []
        for row in rows:
            raw_profile = None
            if row["raw_profile"]:
                try:
                    raw_profile = json.loads(row["raw_profile"])
                except json.JSONDecodeError:
                    raw_profile = None
            out.append(
                {
                    "exists": True,
                    "cashtag": row["formatted_cashtag"] or f"${row['cashtag']}",
                    "display_name": row["display_name"],
                    "pfp_url": row["avatar_url"],
                    "description": None,
                    "url": f"https://cash.app/${row['cashtag']}",
                    "raw_profile": raw_profile,
                }
            )
        return out

    def list_profiles(self, query: str = "", limit: int = 50) -> list[dict[str, Any]]:
        clean = (query or "").strip().lstrip("$@").lower()
        lim = max(1, min(limit, 100))
        with self._lock, self._connect() as conn:
            if clean:
                like = f"%{clean}%"
                rows = conn.execute(
                    """
                    SELECT cashtag, formatted_cashtag, display_name, avatar_url, accent_color,
                           is_verified, is_business, exists_flag, updated_at
                    FROM cashtag_profiles
                    WHERE lower(cashtag) LIKE ? OR lower(coalesce(display_name, '')) LIKE ?
                    ORDER BY updated_at DESC LIMIT ?
                    """,
                    (like, like, lim),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT cashtag, formatted_cashtag, display_name, avatar_url, accent_color,
                           is_verified, is_business, exists_flag, updated_at
                    FROM cashtag_profiles
                    ORDER BY updated_at DESC LIMIT ?
                    """,
                    (lim,),
                ).fetchall()
        return [dict(r) for r in rows]

    def delete_profile(self, clean_tag: str) -> bool:
        key = (clean_tag or "").strip().lstrip("$@").lower()
        if not key:
            return False
        with self._lock, self._connect() as conn:
            cur = conn.execute("DELETE FROM cashtag_profiles WHERE cashtag = ?", (key,))
            return cur.rowcount > 0

    def upsert_profile(self, clean_tag: str, result: dict[str, Any]) -> None:
        raw_profile = result.get("raw_profile")
        avatar_obj = raw_profile.get("avatar") if isinstance(raw_profile, dict) else None
        if not isinstance(avatar_obj, dict):
            avatar_obj = {}
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO cashtag_profiles (
                    cashtag, formatted_cashtag, display_name, avatar_url, accent_color,
                    initial, is_verified, is_business, exists_flag, raw_profile, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(cashtag) DO UPDATE SET
                    formatted_cashtag = excluded.formatted_cashtag,
                    display_name = excluded.display_name,
                    avatar_url = excluded.avatar_url,
                    accent_color = excluded.accent_color,
                    initial = excluded.initial,
                    is_verified = excluded.is_verified,
                    is_business = excluded.is_business,
                    exists_flag = excluded.exists_flag,
                    raw_profile = excluded.raw_profile,
                    updated_at = excluded.updated_at
                """,
                (
                    clean_tag.lower(),
                    result.get("cashtag") or f"${clean_tag}",
                    result.get("display_name"),
                    result.get("pfp_url"),
                    avatar_obj.get("accent_color"),
                    avatar_obj.get("initial"),
                    1 if (isinstance(raw_profile, dict) and raw_profile.get("is_verified_account")) else 0,
                    1 if (isinstance(raw_profile, dict) and raw_profile.get("rate_plan") == "BUSINESS") else 0,
                    1 if result.get("exists", False) else 0,
                    json.dumps(raw_profile) if isinstance(raw_profile, dict) else None,
                    utc_now_iso(),
                ),
            )

    def record_lookup(
        self,
        access_key_id: Optional[str],
        cashtag: str,
        found: bool,
        display_name: Optional[str],
        avatar_url: Optional[str],
        source: str = "live",
    ) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO lookup_history (
                    id, access_key_id, cashtag, found, display_name, avatar_url, source, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    str(uuid.uuid4()),
                    access_key_id,
                    cashtag,
                    1 if found else 0,
                    display_name,
                    avatar_url,
                    source,
                    utc_now_iso(),
                ),
            )

    def list_history(self, limit: int = 100) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM lookup_history ORDER BY created_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [
            {
                "id": r["id"],
                "accessKeyId": r["access_key_id"],
                "cashtag": r["cashtag"],
                "found": bool(r["found"]),
                "displayName": r["display_name"],
                "avatarUrl": r["avatar_url"],
                "source": r["source"],
                "createdAt": r["created_at"],
            }
            for r in rows
        ]


_STORE_INSTANCE: Optional[Any] = None
_STORE_LOCK = threading.Lock()


def get_store() -> Any:
    """Return a singleton SupabaseStore (if configured) or SQLiteStore fallback."""
    global _STORE_INSTANCE
    with _STORE_LOCK:
        if _STORE_INSTANCE is not None:
            return _STORE_INSTANCE
        load_dotenv()
        supa_url = os.environ.get("SUPABASE_URL", "").strip()
        supa_key = os.environ.get("SUPABASE_SERVICE_ROLE_KEY", "").strip()
        if supa_url and supa_key:
            _STORE_INSTANCE = SupabaseStore(supa_url, supa_key)
        else:
            _STORE_INSTANCE = SQLiteStore()
        return _STORE_INSTANCE
