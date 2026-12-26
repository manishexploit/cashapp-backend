import concurrent.futures
import hmac
import json
import os
import re
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Optional
from urllib.parse import parse_qs, unquote, urlparse
from bs4 import BeautifulSoup

from admin_ui import ADMIN_DASHBOARD_HTML
from backend_store import get_admin_secret, get_store, load_dotenv

load_dotenv()

try:
    from curl_cffi import requests as http_client
    USE_CURL_CFFI = True
except ImportError:
    import requests as http_client
    USE_CURL_CFFI = False

# Thread-local keep-alive HTTP session + in-memory TTL cache + live admin runtime controls
_THREAD_LOCAL = threading.local()
_CACHE: dict[str, tuple[float, dict[str, Any]]] = {}
_CACHE_LOCK = threading.Lock()
_CACHE_TTL_SECONDS = 300.0
_SERVER_START_TIME = time.time()

_RUNTIME_LOCK = threading.Lock()
_RUNTIME_SETTINGS: dict[str, Any] = {
    "proxy_override": None,      # str to override env/proxy.txt, "" to disable proxy, None to use env/proxy.txt
    "cache_ttl_seconds": 300,
    "related_search_enabled": True,
}

_ERROR_LOCK = threading.Lock()
_ERROR_LOG: list[dict[str, Any]] = []


def _record_error(endpoint: str, target: str, exc: Any) -> str:
    clean_msg = _sanitize_error(exc)
    entry = {
        "time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "endpoint": endpoint,
        "target": target[:80],
        "error": clean_msg,
    }
    with _ERROR_LOCK:
        _ERROR_LOG.insert(0, entry)
        if len(_ERROR_LOG) > 60:
            del _ERROR_LOG[60:]
    return clean_msg


def _get_cache_ttl() -> float:
    with _RUNTIME_LOCK:
        return float(_RUNTIME_SETTINGS.get("cache_ttl_seconds") or 300)


def _mask_proxy(proxy_url: Optional[str]) -> str:
    if not proxy_url:
        return "None (Direct)"
    return _CRED_URL_RE.sub(r"\1***:***@", proxy_url)

# Strict allowlist for Cash App $cashtags (blocks path traversal / URL injection)
_CASHTAG_RE = re.compile(r"^[A-Za-z0-9_]{1,25}$")
_CRED_URL_RE = re.compile(r"(https?://)[^@\s/]+@", re.IGNORECASE)

# Thread-safe sliding-window rate limiter per client IP
_RATE_LOCK = threading.Lock()
_RATE_BUCKETS: dict[str, list[float]] = {}


def _sanitize_error(exc: Any) -> str:
    """Strip any embedded proxy credentials or secrets before returning error text."""
    msg = str(exc) or "Internal server error"
    msg = _CRED_URL_RE.sub(r"\1***:***@", msg)
    return msg[:300]


def _check_rate_limit(bucket_key: str, max_requests: int, window_seconds: float = 60.0) -> bool:
    now = time.monotonic()
    cutoff = now - window_seconds
    with _RATE_LOCK:
        hits = [t for t in _RATE_BUCKETS.get(bucket_key, []) if t > cutoff]
        if len(hits) >= max_requests:
            _RATE_BUCKETS[bucket_key] = hits
            return False
        hits.append(now)
        _RATE_BUCKETS[bucket_key] = hits
        return True


def _get_session():
    sess = getattr(_THREAD_LOCAL, "session", None)
    if sess is None:
        sess = http_client.Session(impersonate="chrome") if USE_CURL_CFFI else http_client.Session()
        _THREAD_LOCAL.session = sess
    return sess

def _load_proxy() -> Optional[str]:
    """Admin runtime override wins; else CASHAPP_PROXY env; else local proxy.txt."""
    with _RUNTIME_LOCK:
        override = _RUNTIME_SETTINGS.get("proxy_override")
    if override is not None:
        return str(override).strip() or None
    if "CASHAPP_PROXY" in os.environ:
        return os.environ["CASHAPP_PROXY"].strip() or None
    try:
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "proxy.txt")
        with open(path, encoding="utf-8-sig") as f:
            return f.read().strip() or None
    except FileNotFoundError:
        return None


DEFAULT_PROXY = _load_proxy()


def lookup_cashtag(username: str, proxy: Optional[str] = DEFAULT_PROXY) -> dict[str, Any]:
    """
    Look up a public Cash App $cashtag profile.
    Extracts display name, cashtag, profile picture URL, and embedded profile JSON.
    """
    clean_tag = username.strip().lstrip("$")
    if not clean_tag or not _CASHTAG_RE.match(clean_tag):
        raise ValueError("Invalid cashtag format.")

    cache_key = clean_tag.lower()
    now = time.monotonic()
    with _CACHE_LOCK:
        cached = _CACHE.get(cache_key)
        if cached and (now - cached[0]) < _get_cache_ttl():
            return cached[1]

    url = f"https://cash.app/${clean_tag}"
    proxies = {"http": proxy, "https": proxy} if proxy else None

    headers = {
        "accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
        "accept-language": "en-US,en;q=0.9",
    }

    resp = None
    last_exc: Optional[Exception] = None
    for attempt in range(3):
        session = _get_session()
        try:
            if USE_CURL_CFFI:
                # Let impersonate="chrome" supply matching User-Agent & sec-ch-ua headers
                resp = session.get(
                    url,
                    headers=headers,
                    proxies=proxies,
                    timeout=7,
                )
            else:
                req_headers = dict(headers)
                req_headers["user-agent"] = (
                    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                    "AppleWebKit/537.36 (KHTML, like Gecko) "
                    "Chrome/131.0.0.0 Safari/537.36"
                )
                resp = session.get(
                    url,
                    headers=req_headers,
                    proxies=proxies,
                    timeout=7,
                )
            if resp.status_code in (403, 429, 502, 503, 504) and attempt < 2:
                _THREAD_LOCAL.session = None
                continue
            break
        except Exception as exc:
            last_exc = exc
            _THREAD_LOCAL.session = None
            if attempt == 2:
                raise
    if resp is None:
        raise RuntimeError(f"Lookup request failed: {last_exc}")

    if resp.status_code == 404:
        not_found = {"exists": False, "cashtag": f"${clean_tag}", "url": url}
        with _CACHE_LOCK:
            _CACHE[cache_key] = (time.monotonic(), not_found)
        return not_found

    if resp.status_code in (403, 429):
        cf_mitigated = resp.headers.get("cf-mitigated", "")
        raise RuntimeError(
            f"Blocked (HTTP {resp.status_code}, cf-mitigated={cf_mitigated!r}). "
            "Try another US proxy from your Webshare list or wait before retrying."
        )

    resp.raise_for_status()
    html_text = resp.text

    # Fast-path: detect Cloudflare challenge & extract embedded profile JSON via direct regex (~0.2ms vs BeautifulSoup ~150ms)
    head_sample = html_text[:4096].lower()
    if "<title>just a moment" in head_sample or "<title>attention required" in head_sample:
        raise RuntimeError(
            "Cloudflare challenge page returned. Try another proxy IP."
        )

    embedded_profile = _extract_embedded_profile_fast(html_text)
    if embedded_profile:
        display_name = embedded_profile.get("display_name") or embedded_profile.get("name")
        formatted_cashtag = embedded_profile.get("formatted_cashtag") or f"${clean_tag}"
        avatar = embedded_profile.get("avatar")
        if not isinstance(avatar, dict):
            avatar = {}
        candidates = (avatar.get("image_url"), avatar.get("url"), embedded_profile.get("image_url"))
        pfp_url = next((c for c in candidates if isinstance(c, str) and c), None)
        result = {
            "exists": True,
            "cashtag": formatted_cashtag,
            "display_name": display_name,
            "pfp_url": pfp_url,
            "description": None,
            "url": url,
            "raw_profile": embedded_profile,
        }
        with _CACHE_LOCK:
            _CACHE[cache_key] = (time.monotonic(), result)
        return result

    soup = BeautifulSoup(html_text, "html.parser")

    # Detect Cloudflare JS/Turnstile challenge served with HTTP 200
    page_title = soup.title.string.strip() if soup.title and soup.title.string else ""
    if "just a moment" in page_title.lower() or "attention required" in page_title.lower():
        raise RuntimeError(
            f"Cloudflare challenge page returned ({page_title!r}). "
            "Try another proxy IP or use Playwright."
        )

    def get_meta(prop: str) -> Optional[str]:
        tag = soup.find("meta", attrs={"property": prop}) or soup.find("meta", attrs={"name": prop})
        return tag.get("content").strip() if tag and tag.get("content") else None

    og_title = get_meta("og:title")
    og_image = get_meta("og:image") or get_meta("twitter:image")
    og_description = get_meta("og:description") or get_meta("description")

    embedded_profile = _extract_embedded_profile(soup)

    display_name = None
    pfp_url = og_image
    formatted_cashtag = f"${clean_tag}"

    if embedded_profile:
        display_name = embedded_profile.get("display_name") or embedded_profile.get("name")
        formatted_cashtag = embedded_profile.get("formatted_cashtag") or formatted_cashtag
        avatar = embedded_profile.get("avatar")
        if not isinstance(avatar, dict):
            avatar = {}
        candidates = (avatar.get("image_url"), avatar.get("url"), embedded_profile.get("image_url"))
        pfp_url = next((c for c in candidates if isinstance(c, str) and c), pfp_url)

    # Cash App serves generic page metadata when a cashtag doesn't resolve
    exact_tag = re.compile(rf"(?<![\w$])\${re.escape(clean_tag)}(?!\w)", re.IGNORECASE)
    exists = bool(
        embedded_profile
        or exact_tag.search(og_title or "")
        or exact_tag.search(og_description or "")
    )

    if not exists:
        pfp_url = None
    elif not display_name:
        display_name = og_title

    result = {
        "exists": exists,
        "cashtag": formatted_cashtag,
        "display_name": display_name,
        "pfp_url": pfp_url,
        "description": og_description,
        "url": url,
        "raw_profile": embedded_profile,
    }
    with _CACHE_LOCK:
        _CACHE[cache_key] = (time.monotonic(), result)
    return result


_FAST_PROFILE_PATTERNS = [
    (re.compile(r"\bvar\s+profile\s*=\s*(?=\{)"), True),
    (re.compile(r"window\.cashtagProfile\s*=\s*(?=\{)"), False),
    (re.compile(r'"profile"\s*:\s*(?=\{)'), True),
]


def _extract_embedded_profile_fast(html_text: str) -> Optional[dict[str, Any]]:
    """Zero-DOM regex scan for embedded Cash App profile JSON (~0.2ms)."""
    decoder = json.JSONDecoder()
    for pattern, needs_cashtag in _FAST_PROFILE_PATTERNS:
        for match in pattern.finditer(html_text):
            try:
                profile, _ = decoder.raw_decode(html_text, match.end())
            except json.JSONDecodeError:
                continue
            if isinstance(profile, dict) and (not needs_cashtag or "formatted_cashtag" in profile):
                return profile
    return None


def _extract_embedded_profile(soup: BeautifulSoup) -> Optional[dict[str, Any]]:
    """Scan inline scripts for embedded Cash App profile JSON."""
    patterns = [
        (re.compile(r"\bvar\s+profile\s*=\s*(?=\{)"), True),
        (re.compile(r"window\.cashtagProfile\s*=\s*(?=\{)"), False),
        (re.compile(r'"profile"\s*:\s*(?=\{)'), True),
    ]
    decoder = json.JSONDecoder()
    for script in soup.find_all("script"):
        text = script.string or ""
        if not text:
            continue
        for pattern, needs_cashtag in patterns:
            for match in pattern.finditer(text):
                try:
                    profile, _ = decoder.raw_decode(text, match.end())
                except json.JSONDecodeError:
                    continue
                if profile and (not needs_cashtag or "formatted_cashtag" in profile):
                    return profile
    return None


def serve(host: str = "0.0.0.0", port: int = 8787) -> None:
    """Run the HTTP JSON API for Access Key Auth, Admin Management, and $Cashtag Lookup."""
    store = get_store()

    class LookupHandler(BaseHTTPRequestHandler):
        def _client_ip(self) -> str:
            return (self.client_address[0] if self.client_address else "unknown")

        def _write_safe(self, body: bytes) -> None:
            try:
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError):
                pass

        def _send_json(self, status: int, payload: dict[str, Any]) -> None:
            body = json.dumps(payload).encode("utf-8")
            try:
                self.send_response(status)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("X-Frame-Options", "DENY")
                self.send_header("Referrer-Policy", "no-referrer")
                self.send_header("Access-Control-Allow-Origin", "*")
                self.send_header("Access-Control-Allow-Methods", "GET, POST, PATCH, DELETE, OPTIONS")
                self.send_header(
                    "Access-Control-Allow-Headers",
                    "Content-Type, Authorization, X-Admin-Secret, X-Access-Key",
                )
                self.end_headers()
                self._write_safe(body)
            except (BrokenPipeError, ConnectionResetError):
                pass

        def _send_html(self, status: int, html: str) -> None:
            body = html.encode("utf-8")
            try:
                self.send_response(status)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("X-Frame-Options", "DENY")
                self.send_header("Referrer-Policy", "no-referrer")
                self.end_headers()
                self._write_safe(body)
            except (BrokenPipeError, ConnectionResetError):
                pass

        def _read_json_body(self) -> dict[str, Any]:
            length = int(self.headers.get("Content-Length") or "0")
            if length <= 0:
                return {}
            if length > 256 * 1024:
                raise ValueError("Request body too large.")
            raw = self.rfile.read(length).decode("utf-8")
            if not raw.strip():
                return {}
            data = json.loads(raw)
            if not isinstance(data, dict):
                raise ValueError("JSON body must be an object.")
            return data

        def _require_admin(self) -> bool:
            ip = self._client_ip()
            if not _check_rate_limit(f"admin_req:{ip}", max_requests=120, window_seconds=60.0):
                self._send_json(429, {"error": "Too many admin requests. Please wait a minute."})
                return False
            # Strict brute-force check: block IPs with >= 8 failed logins in 5 minutes
            now_m = time.monotonic()
            with _RATE_LOCK:
                fails = [t for t in _RATE_BUCKETS.get(f"admin_bad:{ip}", []) if t > now_m - 300.0]
                _RATE_BUCKETS[f"admin_bad:{ip}"] = fails
                if len(fails) >= 8:
                    self._send_json(429, {"error": "Too many failed admin attempts. Locked for 5 minutes."})
                    return False
            expected = get_admin_secret()
            provided = (self.headers.get("X-Admin-Secret") or "").strip()
            if not provided:
                auth_hdr = (self.headers.get("Authorization") or "").strip()
                if auth_hdr.lower().startswith("bearer "):
                    provided = auth_hdr[7:].strip()
            if not provided or not hmac.compare_digest(provided, expected):
                with _RATE_LOCK:
                    _RATE_BUCKETS.setdefault(f"admin_bad:{ip}", []).append(now_m)
                self._send_json(401, {"error": "Unauthorized: invalid admin secret."})
                return False
            return True

        def do_OPTIONS(self) -> None:
            self._send_json(200, {"ok": True})

        def do_GET(self) -> None:
            parsed = urlparse(self.path)
            path = parsed.path

            if path == "/health":
                # Keep public /health minimal (no internal proxy host or error count disclosure)
                self._send_json(
                    200,
                    {
                        "ok": True,
                        "storage_backend": store.backend_name,
                    },
                )
                return

            if path == "/api/admin/profiles":
                if not self._require_admin():
                    return
                try:
                    params = parse_qs(parsed.query)
                    q = (params.get("q") or [""])[0]
                    limit = int((params.get("limit") or ["60"])[0])
                    self._send_json(200, {"profiles": store.list_profiles(query=q, limit=limit)})
                except Exception as exc:
                    self._send_json(500, {"error": _record_error("/api/admin/profiles", "", exc)})
                return

            if path == "/api/admin/errors":
                if not self._require_admin():
                    return
                with _ERROR_LOCK:
                    errs = list(_ERROR_LOG)
                self._send_json(200, {"errors": errs})
                return

            if path == "/api/admin/settings":
                if not self._require_admin():
                    return
                cur_proxy = _load_proxy()
                with _CACHE_LOCK:
                    cache_total = len(_CACHE)
                    cache_found = sum(1 for _, (_, item) in _CACHE.items() if item.get("exists"))
                with _ERROR_LOCK:
                    err_count = len(_ERROR_LOG)
                with _RUNTIME_LOCK:
                    snap = dict(_RUNTIME_SETTINGS)
                self._send_json(
                    200,
                    {
                        "storageBackend": store.backend_name,
                        "curlCffi": USE_CURL_CFFI,
                        "proxyMasked": _mask_proxy(cur_proxy),
                        "proxyConfigured": bool(cur_proxy),
                        "proxyOverridden": snap.get("proxy_override") is not None,
                        "cacheTotal": cache_total,
                        "cacheFound": cache_found,
                        "cacheTtlSeconds": int(snap.get("cache_ttl_seconds") or 300),
                        "relatedSearchEnabled": bool(snap.get("related_search_enabled", True)),
                        "errorCount": err_count,
                        "uptimeSeconds": int(time.time() - _SERVER_START_TIME),
                    },
                )
                return

            if path in ("/admin", "/admin/"):
                self._send_html(200, ADMIN_DASHBOARD_HTML)
                return

            if path == "/api/admin/keys":
                if not self._require_admin():
                    return
                try:
                    self._send_json(200, {"keys": store.list_keys(), "backend": store.backend_name})
                except Exception as exc:
                    self._send_json(500, {"error": str(exc)})
                return

            if path == "/api/admin/history":
                if not self._require_admin():
                    return
                try:
                    params = parse_qs(parsed.query)
                    limit = min(500, max(1, int((params.get("limit") or ["100"])[0])))
                    self._send_json(200, {"history": store.list_history(limit=limit)})
                except Exception as exc:
                    self._send_json(500, {"error": str(exc)})
                return

            if path == "/search":
                params = parse_qs(parsed.query)
                q = (params.get("q") or params.get("tag") or [""])[0].strip()
                if not q:
                    self._send_json(200, {"results": []})
                    return

                clean_q = q.lstrip("$@").strip()
                results: list[dict[str, Any]] = []
                seen_tags: set[str] = set()

                def _add(item: Optional[dict[str, Any]]) -> None:
                    if not item or not item.get("exists"):
                        return
                    tag_key = str(item.get("cashtag") or "").lstrip("$").lower()
                    if not tag_key or tag_key in seen_tags:
                        return
                    seen_tags.add(tag_key)
                    results.append(item)

                # 1. Instant matching profiles from in-memory cache (0ms)
                q_lower = clean_q.lower()
                now_m = time.monotonic()
                ttl_now = _get_cache_ttl()
                with _CACHE_LOCK:
                    for ck, (ts, item) in list(_CACHE.items()):
                        if (now_m - ts) >= ttl_now or not item.get("exists"):
                            continue
                        dn = str(item.get("display_name") or "").lower()
                        if q_lower in ck or q_lower in dn:
                            _add(item)

                # 2. Build fast parallel candidates: exact tag + high-hit related variants + Supabase cache
                proxy_val = _load_proxy()
                with _RUNTIME_LOCK:
                    related_on = bool(_RUNTIME_SETTINGS.get("related_search_enabled", True))
                live_candidates: list[str] = []
                if _CASHTAG_RE.match(clean_q):
                    raw_variants = [clean_q]
                    if related_on and len(clean_q) >= 2:
                        suffixes = ("1", "2", "3", "7", "01", "99", "23", "x")
                        for suf in suffixes:
                            cand = f"{clean_q}{suf}"
                            if _CASHTAG_RE.match(cand):
                                raw_variants.append(cand)
                        if len(clean_q) <= 16 and not q_lower.startswith("the"):
                            raw_variants.append(f"the{clean_q}")
                    for cand in raw_variants:
                        cl = cand.lower()
                        if cl in seen_tags:
                            continue
                        # Skip tags recently known not to exist in memory cache
                        with _CACHE_LOCK:
                            hit = _CACHE.get(cl)
                            if hit and (now_m - hit[0]) < ttl_now:
                                continue
                        live_candidates.append(cand)

                def _probe_one(tag_candidate: str) -> Optional[dict[str, Any]]:
                    try:
                        res = lookup_cashtag(tag_candidate, proxy=proxy_val)
                        if res.get("exists"):
                            threading.Thread(
                                target=store.upsert_profile,
                                args=(tag_candidate, res),
                                daemon=True,
                            ).start()
                            return res
                    except Exception:
                        pass
                    return None

                def _search_db() -> list[dict[str, Any]]:
                    try:
                        return store.search_profiles(clean_q, limit=12)
                    except Exception:
                        return []

                # Run DB search + exact + related live lookups simultaneously (strict 3.2s budget)
                executor = concurrent.futures.ThreadPoolExecutor(
                    max_workers=min(10, max(2, len(live_candidates) + 1))
                )
                try:
                    db_future = executor.submit(_search_db)
                    probe_futures = [executor.submit(_probe_one, c) for c in live_candidates[:9]]
                    all_futures = [db_future, *probe_futures]
                    try:
                        for fut in concurrent.futures.as_completed(all_futures, timeout=3.2):
                            try:
                                val = fut.result()
                                if fut is db_future and isinstance(val, list):
                                    for row in val:
                                        _add(row)
                                elif isinstance(val, dict) and val.get("exists"):
                                    _add(val)
                            except Exception:
                                pass
                    except concurrent.futures.TimeoutError:
                        # Collect any already-finished futures without waiting further
                        for fut in all_futures:
                            if fut.done():
                                try:
                                    val = fut.result()
                                    if fut is db_future and isinstance(val, list):
                                        for row in val:
                                            _add(row)
                                    elif isinstance(val, dict) and val.get("exists"):
                                        _add(val)
                                except Exception:
                                    pass
                finally:
                    executor.shutdown(wait=False, cancel_futures=True)

                # Rank exact cashtag match first, then prefix matches, then display-name matches
                results.sort(
                    key=lambda r: (
                        0 if str(r.get("cashtag") or "").lstrip("$").lower() == q_lower else
                        1 if str(r.get("cashtag") or "").lstrip("$").lower().startswith(q_lower) else
                        2 if str(r.get("display_name") or "").lower().startswith(q_lower) else 3
                    )
                )
                self._send_json(200, {"results": results[:12]})
                return

            if path == "/lookup":
                params = parse_qs(parsed.query)
                tag = (params.get("tag") or params.get("q") or [""])[0].strip()
                if not tag:
                    self._send_json(400, {"error": "Missing query parameter 'tag'"})
                    return

                clean_tag = tag.lstrip("$").strip()
                if not _CASHTAG_RE.match(clean_tag):
                    self._send_json(400, {"exists": False, "error": "Invalid cashtag format."})
                    return
                raw_key = (self.headers.get("X-Access-Key") or "").strip() or None

                try:
                    # 1. Instant 0ms in-memory cache hit (avoids blocking on Supabase round-trips)
                    cache_key = clean_tag.lower()
                    with _CACHE_LOCK:
                        mem_hit = _CACHE.get(cache_key)
                        mem_result = mem_hit[1] if mem_hit and (time.monotonic() - mem_hit[0]) < _get_cache_ttl() else None

                    if mem_result is not None:
                        result = mem_result
                        source = "cache"
                    else:
                        # 2. Fast live lookup (reload proxy dynamically); persist to Supabase asynchronously
                        result = lookup_cashtag(tag, proxy=_load_proxy())
                        source = "live"

                    def _log_async(r=result, src=source, rk=raw_key, ct=clean_tag):
                        try:
                            if src == "live":
                                store.upsert_profile(ct, r)
                            ak_id = store.resolve_key_id(rk) if rk else None
                            store.record_lookup(
                                access_key_id=ak_id,
                                cashtag=r.get("cashtag") or f"${ct}",
                                found=bool(r.get("exists")),
                                display_name=r.get("display_name"),
                                avatar_url=r.get("pfp_url"),
                                source=src,
                            )
                        except Exception:
                            pass

                    threading.Thread(target=_log_async, daemon=True).start()
                    self._send_json(200, result)
                except Exception as exc:
                    err_msg = _record_error("/lookup", clean_tag, exc)
                    self._send_json(502, {"exists": False, "error": err_msg})
                return

            self._send_json(
                404,
                {"error": "Not found. Available: /health, /admin, /lookup?tag=$username, /api/auth/verify, /api/admin/*"},
            )

        def do_POST(self) -> None:
            parsed = urlparse(self.path)
            path = parsed.path

            if path == "/api/auth/verify":
                if not _check_rate_limit(f"verify:{self._client_ip()}", max_requests=25, window_seconds=60.0):
                    self._send_json(
                        429,
                        {"valid": False, "status": "error", "message": "Too many attempts. Please wait a minute and try again."},
                    )
                    return
                try:
                    body = self._read_json_body()
                except Exception as exc:
                    self._send_json(400, {"valid": False, "status": "invalid", "message": _sanitize_error(exc)})
                    return

                raw_key = str(body.get("accessKey") or body.get("key") or "").strip()
                device_id = str(body.get("deviceId") or "").strip() or None
                try:
                    res = store.verify_key(raw_key, device_id=device_id)
                    http_status = 200 if res.get("valid") else 401
                    self._send_json(http_status, res)
                except Exception as exc:
                    self._send_json(
                        500,
                        {"valid": False, "status": "error", "message": f"Verification error: {_sanitize_error(exc)}"},
                    )
                return

            if path == "/api/admin/keys":
                if not self._require_admin():
                    return
                try:
                    body = self._read_json_body()
                    created = store.create_key(
                        label=str(body.get("label") or ""),
                        owner_name=str(body.get("ownerName") or ""),
                        owner_contact=str(body.get("ownerContact") or ""),
                        expires_in_days=body.get("expiresInDays"),
                        expires_at=body.get("expiresAt"),
                        max_devices=int(body.get("maxDevices") or 1),
                        custom_key=body.get("customKey"),
                    )
                    self._send_json(201, created)
                except ValueError as exc:
                    self._send_json(400, {"error": str(exc)})
                except Exception as exc:
                    self._send_json(500, {"error": str(exc)})
                return

            if path == "/api/admin/test-lookup":
                if not self._require_admin():
                    return
                try:
                    body = self._read_json_body()
                    raw_tag = str(body.get("tag") or "").strip().lstrip("$@")
                    force_live = bool(body.get("forceLive", True))
                    if not _CASHTAG_RE.match(raw_tag):
                        self._send_json(400, {"error": "Invalid cashtag format."})
                        return
                    if force_live:
                        with _CACHE_LOCK:
                            _CACHE.pop(raw_tag.lower(), None)
                    t0 = time.monotonic()
                    res = lookup_cashtag(raw_tag, proxy=_load_proxy())
                    elapsed_ms = int((time.monotonic() - t0) * 1000)
                    if res.get("exists"):
                        store.upsert_profile(raw_tag, res)
                    self._send_json(200, {"result": res, "elapsedMs": elapsed_ms, "forceLive": force_live})
                except Exception as exc:
                    err_msg = _record_error("/api/admin/test-lookup", "", exc)
                    self._send_json(502, {"error": err_msg})
                return

            if path == "/api/admin/profiles":
                if not self._require_admin():
                    return
                try:
                    body = self._read_json_body()
                    raw_tag = str(body.get("cashtag") or "").strip().lstrip("$@")
                    if not _CASHTAG_RE.match(raw_tag):
                        self._send_json(400, {"error": "Invalid cashtag (letters, numbers, underscore only)."})
                        return
                    display_name = str(body.get("displayName") or "").strip()[:80] or f"${raw_tag}"
                    pfp_url = str(body.get("pfpUrl") or "").strip()[:500] or None
                    if pfp_url and not re.match(r"^https?://", pfp_url, re.IGNORECASE):
                        self._send_json(400, {"error": "Profile Photo URL must start with https:// or http://"})
                        return
                    accent = str(body.get("accentColor") or "#00E013").strip()
                    if not re.match(r"^#[0-9a-fA-F]{6}$", accent):
                        accent = "#00E013"
                    is_verified = bool(body.get("isVerified", False))
                    is_business = bool(body.get("isBusiness", False))
                    formatted_tag = f"${raw_tag}"
                    initial = (display_name.lstrip("$")[:1] or "C").upper()
                    result_obj = {
                        "exists": True,
                        "cashtag": formatted_tag,
                        "display_name": display_name,
                        "pfp_url": pfp_url,
                        "description": None,
                        "url": f"https://cash.app/{formatted_tag}",
                        "raw_profile": {
                            "display_name": display_name,
                            "formatted_cashtag": formatted_tag,
                            "is_verified_account": is_verified,
                            "rate_plan": "BUSINESS" if is_business else "PERSONAL",
                            "avatar": {
                                "image_url": pfp_url,
                                "initial": initial,
                                "accent_color": accent,
                            },
                        },
                    }
                    store.upsert_profile(raw_tag, result_obj)
                    with _CACHE_LOCK:
                        _CACHE[raw_tag.lower()] = (time.monotonic(), result_obj)
                    self._send_json(200, {"saved": True, "profile": result_obj})
                except Exception as exc:
                    self._send_json(500, {"error": _record_error("/api/admin/profiles", "", exc)})
                return

            if path == "/api/admin/cache/clear":
                if not self._require_admin():
                    return
                try:
                    body = self._read_json_body()
                    mode = str(body.get("mode") or "all").lower()
                    with _CACHE_LOCK:
                        before = len(_CACHE)
                        if mode == "negative":
                            for k in [ck for ck, (_, item) in _CACHE.items() if not item.get("exists")]:
                                _CACHE.pop(k, None)
                        else:
                            _CACHE.clear()
                        after = len(_CACHE)
                    self._send_json(200, {"cleared": before - after, "remaining": after, "mode": mode})
                except Exception as exc:
                    self._send_json(500, {"error": _sanitize_error(exc)})
                return

            if path == "/api/admin/settings":
                if not self._require_admin():
                    return
                try:
                    body = self._read_json_body()
                    with _RUNTIME_LOCK:
                        if body.get("resetProxy"):
                            _RUNTIME_SETTINGS["proxy_override"] = None
                        elif "proxyUrl" in body:
                            val = str(body.get("proxyUrl") or "").strip()
                            if val and not re.match(r"^(https?|socks5h?)://", val, re.IGNORECASE):
                                self._send_json(400, {"error": "Proxy URL must start with http://, https://, or socks5://"})
                                return
                            _RUNTIME_SETTINGS["proxy_override"] = val
                        if "cacheTtlSeconds" in body:
                            ttl = max(30, min(int(body["cacheTtlSeconds"]), 86400))
                            _RUNTIME_SETTINGS["cache_ttl_seconds"] = ttl
                        if "relatedSearchEnabled" in body:
                            _RUNTIME_SETTINGS["related_search_enabled"] = bool(body["relatedSearchEnabled"])
                    # Reset thread-local session so new proxy takes effect immediately
                    _THREAD_LOCAL.session = None
                    cur_proxy = _load_proxy()
                    self._send_json(
                        200,
                        {
                            "ok": True,
                            "proxyMasked": _mask_proxy(cur_proxy),
                            "proxyConfigured": bool(cur_proxy),
                            "cacheTtlSeconds": int(_RUNTIME_SETTINGS["cache_ttl_seconds"]),
                            "relatedSearchEnabled": bool(_RUNTIME_SETTINGS["related_search_enabled"]),
                        },
                    )
                except Exception as exc:
                    self._send_json(400, {"error": _sanitize_error(exc)})
                return

            if path == "/api/admin/diagnostics":
                if not self._require_admin():
                    return
                checks: list[dict[str, Any]] = []
                t0 = time.monotonic()
                try:
                    keys = store.list_keys(limit=1)
                    checks.append({
                        "name": f"Database ({store.backend_name})",
                        "ok": True,
                        "ms": int((time.monotonic() - t0) * 1000),
                        "detail": f"Connected ({len(keys)} sample row ok)",
                    })
                except Exception as exc:
                    checks.append({
                        "name": f"Database ({store.backend_name})",
                        "ok": False,
                        "ms": int((time.monotonic() - t0) * 1000),
                        "detail": _sanitize_error(exc),
                    })
                t1 = time.monotonic()
                try:
                    with _CACHE_LOCK:
                        _CACHE.pop("lol", None)
                    probe = lookup_cashtag("lol", proxy=_load_proxy())
                    checks.append({
                        "name": "Live Cash App Lookup ($lol)",
                        "ok": bool(probe.get("exists")),
                        "ms": int((time.monotonic() - t1) * 1000),
                        "detail": f"{probe.get('display_name') or 'Not found'} (pfp={'yes' if probe.get('pfp_url') else 'no'})",
                    })
                except Exception as exc:
                    checks.append({
                        "name": "Live Cash App Lookup ($lol)",
                        "ok": False,
                        "ms": int((time.monotonic() - t1) * 1000),
                        "detail": _sanitize_error(exc),
                    })
                self._send_json(
                    200,
                    {
                        "ok": all(c["ok"] for c in checks),
                        "proxyMasked": _mask_proxy(_load_proxy()),
                        "checks": checks,
                    },
                )
                return

            self._send_json(404, {"error": "Not found"})

        def do_PATCH(self) -> None:
            parsed = urlparse(self.path)
            path = parsed.path
            prefix = "/api/admin/keys/"
            if path.startswith(prefix) and len(path) > len(prefix):
                if not self._require_admin():
                    return
                key_id = unquote(path[len(prefix):]).strip("/")
                try:
                    body = self._read_json_body()
                    updated = store.update_key(key_id, body)
                    if not updated:
                        self._send_json(404, {"error": "Access key not found."})
                        return
                    self._send_json(200, {"record": updated})
                except ValueError as exc:
                    self._send_json(400, {"error": str(exc)})
                except Exception as exc:
                    self._send_json(500, {"error": str(exc)})
                return
            self._send_json(404, {"error": "Not found"})

        def do_DELETE(self) -> None:
            parsed = urlparse(self.path)
            path = parsed.path
            prefix = "/api/admin/keys/"
            if path.startswith(prefix) and len(path) > len(prefix):
                if not self._require_admin():
                    return
                key_id = unquote(path[len(prefix):]).strip("/")
                try:
                    deleted = store.delete_key(key_id)
                    if not deleted:
                        self._send_json(404, {"error": "Access key not found."})
                        return
                    self._send_json(200, {"deleted": True, "id": key_id})
                except Exception as exc:
                    self._send_json(500, {"error": str(exc)})
                return

            profile_prefix = "/api/admin/profiles/"
            if path.startswith(profile_prefix) and len(path) > len(profile_prefix):
                if not self._require_admin():
                    return
                tag_key = unquote(path[len(profile_prefix):]).strip("/").lstrip("$@").lower()
                try:
                    store.delete_profile(tag_key)
                    with _CACHE_LOCK:
                        _CACHE.pop(tag_key, None)
                    self._send_json(200, {"deleted": True, "cashtag": tag_key})
                except Exception as exc:
                    self._send_json(500, {"error": _sanitize_error(exc)})
                return

            if path == "/api/admin/errors":
                if not self._require_admin():
                    return
                with _ERROR_LOCK:
                    _ERROR_LOG.clear()
                self._send_json(200, {"cleared": True})
                return

            self._send_json(404, {"error": "Not found"})

        def log_message(self, format: str, *args: Any) -> None:
            sys.stdout.write(f"[cashtag_lookup] {format % args}\n")
            sys.stdout.flush()

    server = ThreadingHTTPServer((host, port), LookupHandler)
    print(
        f"Cashtag lookup & Access Key server listening on http://{host}:{port} "
        f"(storage={store.backend_name}, proxy={'set' if _load_proxy() else 'none'}, admin=http://127.0.0.1:{port}/admin)"
    )
    sys.stdout.flush()
    server.serve_forever()


if __name__ == "__main__":
    if "--serve" in sys.argv:
        port = int(os.environ.get("PORT") or os.environ.get("CASHTAG_LOOKUP_PORT") or "8787")
        for idx, arg in enumerate(sys.argv):
            if arg == "--port" and idx + 1 < len(sys.argv):
                port = int(sys.argv[idx + 1])
        serve(port=port)
    elif "--create-key" in sys.argv:
        store = get_store()
        label = "CLI Key"
        days = None
        for idx, arg in enumerate(sys.argv):
            if arg == "--label" and idx + 1 < len(sys.argv):
                label = sys.argv[idx + 1]
            if arg == "--days" and idx + 1 < len(sys.argv):
                days = float(sys.argv[idx + 1])
        res = store.create_key(label=label, expires_in_days=days)
        print(json.dumps(res, indent=2))
    else:
        tag = sys.argv[1] if len(sys.argv) > 1 else input("Enter Cash App username (e.g. $username): ")
        try:
            result = lookup_cashtag(tag, proxy=_load_proxy())
            print(json.dumps(result, indent=2))
        except Exception as exc:
            print(f"Lookup failed: {exc}")
