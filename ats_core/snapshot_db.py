"""SQLite + FTS5 snapshot builder, Windows-safe immutable reloader, and query engine.

Internal modules in shared/ats_core MUST use relative imports only.
"""
from __future__ import annotations

import asyncio
import gzip
import hashlib
import ipaddress
import logging
import math
import os
import re
import shutil
import sqlite3
import tempfile
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence
from urllib.parse import urlsplit

import httpx

from .normalizer import JOB_COLUMNS, normalize_utc_iso
from .storage_adapter import R2StorageAdapter, resolve_r2_env

logger = logging.getLogger(__name__)

SCHEMA_SQL = """
PRAGMA journal_mode=DELETE;
PRAGMA page_size=4096;

CREATE TABLE IF NOT EXISTS jobs (
    job_uid TEXT PRIMARY KEY,
    ats TEXT NOT NULL,
    region TEXT NOT NULL,
    company_slug TEXT NOT NULL,
    company_name TEXT NOT NULL,
    company_tags TEXT NOT NULL DEFAULT '',
    job_id TEXT NOT NULL,
    title TEXT NOT NULL,
    job_url TEXT NOT NULL,
    location TEXT NOT NULL DEFAULT '',
    country_code TEXT NOT NULL DEFAULT '',
    department TEXT NOT NULL DEFAULT '',
    workplace_type TEXT NOT NULL DEFAULT 'unspecified',
    is_remote INTEGER NOT NULL DEFAULT 0,
    employment_type TEXT NOT NULL DEFAULT 'unspecified',
    seniority TEXT NOT NULL DEFAULT 'unspecified',
    salary_min INTEGER,
    salary_max INTEGER,
    salary_currency TEXT NOT NULL DEFAULT '',
    salary_period TEXT NOT NULL DEFAULT 'unspecified',
    salary_raw TEXT NOT NULL DEFAULT '',
    tech_tags TEXT NOT NULL DEFAULT '',
    summary_snippet TEXT NOT NULL DEFAULT '',
    published_at TEXT NOT NULL DEFAULT '',
    first_seen_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_jobs_ats ON jobs(ats);
CREATE INDEX IF NOT EXISTS idx_jobs_company_slug ON jobs(company_slug);
CREATE INDEX IF NOT EXISTS idx_jobs_is_remote ON jobs(is_remote);
CREATE INDEX IF NOT EXISTS idx_jobs_workplace_type ON jobs(workplace_type);
CREATE INDEX IF NOT EXISTS idx_jobs_seniority ON jobs(seniority);
CREATE INDEX IF NOT EXISTS idx_jobs_salary_currency ON jobs(salary_currency);
CREATE INDEX IF NOT EXISTS idx_jobs_salary_period ON jobs(salary_period);
CREATE INDEX IF NOT EXISTS idx_jobs_salary_min ON jobs(salary_min);
CREATE INDEX IF NOT EXISTS idx_jobs_salary_max ON jobs(salary_max);
CREATE INDEX IF NOT EXISTS idx_jobs_first_seen_at ON jobs(first_seen_at);
CREATE INDEX IF NOT EXISTS idx_jobs_published_at ON jobs(published_at);

CREATE VIRTUAL TABLE IF NOT EXISTS jobs_fts USING fts5(
    title,
    company_name,
    department,
    location,
    tech_tags,
    summary_snippet,
    content='jobs',
    content_rowid='rowid'
);

CREATE TABLE IF NOT EXISTS companies (
    company_slug TEXT NOT NULL,
    ats TEXT NOT NULL,
    region TEXT NOT NULL DEFAULT 'us',
    api_slug TEXT NOT NULL DEFAULT '',
    company_name TEXT NOT NULL DEFAULT '',
    active_jobs INTEGER NOT NULL DEFAULT 0,
    yc_batch TEXT NOT NULL DEFAULT '',
    industries TEXT NOT NULL DEFAULT '',
    website TEXT NOT NULL DEFAULT '',
    last_synced_at TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (ats, company_slug)
);
"""

MAX_SNAPSHOT_DOWNLOAD_BYTES = 50 * 1024 * 1024
MAX_SNAPSHOT_SQLITE_BYTES = 256 * 1024 * 1024
MAX_QUERY_CHARS = 256
MAX_QUERY_TOKENS = 16
MAX_FILTER_ITEMS = 100
MAX_FILTER_ITEM_CHARS = 128

_SHA256_HEX_RE = re.compile(r"\A[0-9a-f]{64}\Z")
_FTS_SPLIT_RE = re.compile(r"[\s,]+")
_VALID_SORT_BY = frozenset({"newest", "salary_desc", "relevance"})
_NEWEST_ORDER = "COALESCE(NULLIF(j.published_at, ''), j.first_seen_at) DESC, j.job_uid ASC"
_SALARY_DESC_ORDER = (
    "(j.salary_currency = 'USD' AND j.salary_period = 'yearly') DESC, "
    "COALESCE(j.salary_max, j.salary_min, -1) DESC, j.job_uid ASC"
)


def init_snapshot_db(conn: sqlite3.Connection) -> None:
    """Create the 25-column jobs table, indexes, FTS5 table, and companies table."""
    conn.executescript(SCHEMA_SQL)
    conn.commit()


def rebuild_fts(conn: sqlite3.Connection) -> None:
    """Rebuild the external-content FTS5 index from the jobs table."""
    conn.execute("INSERT INTO jobs_fts(jobs_fts) VALUES('rebuild');")
    conn.commit()


def insert_jobs(conn: sqlite3.Connection, jobs: Iterable[Mapping[str, Any]]) -> int:
    """Bulk-insert normalized 25-column job dicts using INSERT OR REPLACE."""
    placeholders = ", ".join("?" for _ in JOB_COLUMNS)
    col_list = ", ".join(JOB_COLUMNS)
    sql = f"INSERT OR REPLACE INTO jobs ({col_list}) VALUES ({placeholders})"
    rows: list[tuple[Any, ...]] = []
    for job in jobs:
        rows.append(tuple(job.get(col) for col in JOB_COLUMNS))
    if not rows:
        return 0
    conn.executemany(sql, rows)
    conn.commit()
    return len(rows)


def upsert_companies(conn: sqlite3.Connection, companies: Iterable[Mapping[str, Any]]) -> int:
    """Bulk-upsert company metadata preserving api_slug for case-sensitive ATS (Lever)."""
    sql = """
    INSERT OR REPLACE INTO companies (
        company_slug, ats, region, api_slug, company_name,
        active_jobs, yc_batch, industries, website, last_synced_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """
    rows: list[tuple[Any, ...]] = []
    for comp in companies:
        slug_norm = str(comp.get("company_slug") or "").strip().lower()
        api_slug = str(comp.get("api_slug") or slug_norm).strip()
        industries = comp.get("industries") or ""
        if isinstance(industries, (list, tuple)):
            industries_str = ",".join(str(x).strip() for x in industries if str(x).strip())
        else:
            industries_str = str(industries).strip()
        rows.append(
            (
                slug_norm,
                str(comp.get("ats") or "").strip(),
                str(comp.get("region") or "us").strip(),
                api_slug,
                str(comp.get("company_name") or slug_norm).strip(),
                int(comp.get("active_jobs") or 0),
                str(comp.get("yc_batch") or "").strip(),
                industries_str,
                str(comp.get("website") or "").strip(),
                str(comp.get("last_synced_at") or comp.get("last_verified_at") or "").strip(),
            )
        )
    if not rows:
        return 0
    conn.executemany(sql, rows)
    conn.commit()
    return len(rows)


def finalize_snapshot_db(
    db_path: str | Path,
    gz_path: str | Path | None = None,
) -> tuple[str, int]:
    """Run VACUUM FIRST, then FTS5 rebuild, then integrity_check, and optional atomic gzip.

    Returns (sha256_hex, size_bytes) of gz_path if provided, else of db_path.
    """
    db_file = Path(db_path)
    conn = sqlite3.connect(str(db_file))
    try:
        conn.execute("VACUUM;")
        conn.execute("INSERT INTO jobs_fts(jobs_fts) VALUES('rebuild');")
        conn.commit()
        check = conn.execute("PRAGMA integrity_check;").fetchone()
        if not check or str(check[0]).lower() != "ok":
            raise RuntimeError(f"SQLite integrity_check failed: {check!r}")
    finally:
        conn.close()

    if gz_path is not None:
        out_gz = Path(gz_path)
        out_gz.parent.mkdir(parents=True, exist_ok=True)
        tmp_gz = out_gz.with_name(f"{out_gz.name}.{os.getpid()}.{uuid.uuid4().hex[:8]}.tmp")
        try:
            with db_file.open("rb") as f_in, gzip.open(tmp_gz, "wb", compresslevel=6) as f_out:
                shutil.copyfileobj(f_in, f_out, length=65_536)
            os.replace(tmp_gz, out_gz)
        except BaseException:
            tmp_gz.unlink(missing_ok=True)
            raise
        target = out_gz
    else:
        target = db_file

    digest = hashlib.sha256()
    size_bytes = 0
    with target.open("rb") as f:
        while True:
            chunk = f.read(65_536)
            if not chunk:
                break
            digest.update(chunk)
            size_bytes += len(chunk)
    return digest.hexdigest(), size_bytes


def sanitize_fts5_query(raw: str | None) -> str:
    """Escape tokens for FTS5 MATCH so special chars (C++, Node.js, AI/ML, full-stack, foo:bar) never error."""
    if not raw:
        return ""
    tokens = [tok.strip() for tok in _FTS_SPLIT_RE.split(str(raw)) if tok.strip()]
    if not tokens:
        return ""
    quoted = ['"' + tok.replace('"', '""') + '"' for tok in tokens]
    return " ".join(quoted)


def open_readonly_connection(db_path: str | Path) -> sqlite3.Connection:
    """Open a Windows-safe short-lived read-only SQLite connection using resolve().as_uri()."""
    uri = f"{Path(db_path).resolve().as_uri()}?mode=ro"
    conn = sqlite3.connect(uri, uri=True, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def _validate_finite_int(val: Any, name: str) -> int:
    if isinstance(val, bool):
        raise ValueError(f"{name} must be an integer or finite float, got bool {val!r}")
    if isinstance(val, float) and not math.isfinite(val):
        raise ValueError(f"{name} must be finite, got {val!r}")
    try:
        return int(val)
    except (TypeError, ValueError, OverflowError) as exc:
        raise ValueError(f"Invalid numeric value for {name}: {val!r}") from exc


def _escape_like(val: str) -> str:
    return val.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def validate_query_bounds(
    *,
    query: str | None = None,
    company_slugs: Sequence[str] | str | None = None,
    ats: Sequence[str] | str | None = None,
    workplace_types: Sequence[str] | str | None = None,
    departments: Sequence[str] | str | None = None,
    seniorities: Sequence[str] | str | None = None,
    location_contains: str | None = None,
) -> None:
    """Validate shared query length, token count, and filter list bounds."""
    if query is not None:
        if not isinstance(query, str):
            raise ValueError(f"query must be a string, got {type(query).__name__}")
        if len(query) > MAX_QUERY_CHARS:
            raise ValueError(f"query length {len(query)} exceeds max {MAX_QUERY_CHARS}")
        tokens = [tok for tok in _FTS_SPLIT_RE.split(query.strip()) if tok]
        if len(tokens) > MAX_QUERY_TOKENS:
            raise ValueError(f"query token count {len(tokens)} exceeds max {MAX_QUERY_TOKENS}")

    if location_contains is not None:
        if not isinstance(location_contains, str):
            raise ValueError(f"location_contains must be a string, got {type(location_contains).__name__}")
        if len(location_contains) > MAX_FILTER_ITEM_CHARS:
            raise ValueError(
                f"location_contains length {len(location_contains)} exceeds max {MAX_FILTER_ITEM_CHARS}"
            )

    filter_groups: tuple[tuple[str, Sequence[str] | str | None], ...] = (
        ("company_slugs", company_slugs),
        ("ats", ats),
        ("workplace_types", workplace_types),
        ("departments", departments),
        ("seniorities", seniorities),
    )
    for name, value in filter_groups:
        if value is None:
            continue
        if isinstance(value, str):
            items: list[Any] = [value]
        elif isinstance(value, Sequence) and not isinstance(value, (bytes, bytearray)):
            items = list(value)
        else:
            raise ValueError(f"{name} must be a string or sequence of strings, got {type(value).__name__}")
        if len(items) > MAX_FILTER_ITEMS:
            raise ValueError(f"{name} item count {len(items)} exceeds max {MAX_FILTER_ITEMS}")
        for item in items:
            if item is None:
                continue
            if not isinstance(item, str):
                raise ValueError(f"{name} items must be strings, got {type(item).__name__}")
            if len(item) > MAX_FILTER_ITEM_CHARS:
                raise ValueError(f"{name} item length {len(item)} exceeds max {MAX_FILTER_ITEM_CHARS}")


def _is_disallowed_ip_host(host: str) -> bool:
    """Return True if host is localhost or a private/loopback/link-local/reserved/multicast/unspecified IP."""
    raw = host.strip().strip("[]")
    if not raw:
        return True
    if raw.lower() in ("localhost", "localhost."):
        return True
    try:
        addr = ipaddress.ip_address(raw)
    except ValueError:
        return False
    return (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_reserved
        or addr.is_multicast
        or addr.is_unspecified
    )


def _validate_snapshot_https_url(url: str) -> str:
    raw = str(url or "").strip()
    try:
        parsed = urlsplit(raw)
    except ValueError as exc:
        raise ValueError(f"Invalid SNAPSHOT_URL: {url!r}") from exc
    if parsed.scheme.lower() != "https" or not parsed.netloc:
        raise ValueError(f"SNAPSHOT_URL must be an https:// URL with a non-empty host, got {url!r}")
    if parsed.username or parsed.password:
        raise ValueError("SNAPSHOT_URL must not contain userinfo credentials")
    port = parsed.port
    if port not in (None, 443):
        raise ValueError(f"SNAPSHOT_URL must use default HTTPS port 443, got {port!r}")
    if _is_disallowed_ip_host(parsed.hostname or ""):
        raise ValueError(f"SNAPSHOT_URL host is not allowed: {parsed.hostname!r}")
    return raw


async def _validate_https_request(request: httpx.Request) -> None:
    """Enforce HTTPS, default port 443, no userinfo, and public host on snapshot requests."""
    if (request.url.scheme or "").lower() != "https" or not request.url.host:
        raise ValueError(f"Blocked non-HTTPS or hostless snapshot request URL: {request.url}")
    if request.url.userinfo:
        raise ValueError("Blocked snapshot request URL containing userinfo credentials")
    if request.url.port not in (None, 443):
        raise ValueError(f"Blocked snapshot request URL with non-443 port: {request.url.port!r}")
    if _is_disallowed_ip_host(request.url.host):
        raise ValueError(f"Blocked snapshot request URL targeting disallowed host: {request.url.host!r}")


def _normalize_snapshot_sha256(raw: str | None) -> str | None:
    if raw is None:
        return None
    if not isinstance(raw, str):
        raise ValueError(f"SNAPSHOT_SHA256 must be a string, got {type(raw).__name__}")
    normalized = raw.strip().lower()
    if not normalized:
        return None
    if _SHA256_HEX_RE.fullmatch(normalized) is None:
        raise ValueError(f"SNAPSHOT_SHA256 must be a 64-character hex SHA-256 digest, got {raw!r}")
    return normalized


def _verify_snapshot_schema(db_path: Path) -> None:
    """Verify jobs, companies, and jobs_fts tables are present and queryable."""
    conn = open_readonly_connection(db_path)
    try:
        row = conn.execute("SELECT COUNT(*) FROM jobs").fetchone()
        _ = row[0] if row else 0
        comp_row = conn.execute("SELECT COUNT(*) FROM companies").fetchone()
        _ = comp_row[0] if comp_row else 0
        fts_row = conn.execute("SELECT COUNT(*) FROM jobs_fts WHERE jobs_fts MATCH '\"a\"'").fetchone()
        _ = fts_row[0] if fts_row else 0
    finally:
        conn.close()


def clamp_hours(hours: int | float | None, *, default: int = 24, minimum: int = 1, maximum: int = 720) -> int:
    """Clamp hours/postedWithinHours strictly to 1..720."""
    if hours is None:
        return default
    val = _validate_finite_int(hours, "hours")
    return max(minimum, min(maximum, val))


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            chunk = f.read(65_536)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def _is_gzip_file(path: Path) -> bool:
    if path.suffix.lower() == ".gz":
        return True
    with path.open("rb") as f:
        return f.read(2) == b"\x1f\x8b"


class SnapshotManager:
    """Windows-safe immutable snapshot loader with single-flight TTL reload & fail-safe retention.

    Load priority (unified with L194 fail-fast R2 rule):
    1. SNAPSHOT_PATH (local .sqlite or .sqlite.gz)
    2. SNAPSHOT_URL (HTTP GET)
    3. R2_* env vars via resolve_r2_env() (partial R2 config raises ValueError fail-fast)
    """

    def __init__(
        self,
        *,
        snapshot_path: str | Path | None = None,
        snapshot_url: str | None = None,
        snapshot_sha256: str | None = None,
        max_download_bytes: int = MAX_SNAPSHOT_DOWNLOAD_BYTES,
        max_decompressed_bytes: int = MAX_SNAPSHOT_SQLITE_BYTES,
        r2_object_key: str = "jobs_latest.sqlite.gz",
        ttl_seconds: float | None = None,
        cache_dir: str | Path | None = None,
        environ: Mapping[str, str] | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._env = os.environ if environ is None else environ
        raw_path = snapshot_path if snapshot_path is not None else self._env.get("SNAPSHOT_PATH", "")
        raw_url = snapshot_url if snapshot_url is not None else self._env.get("SNAPSHOT_URL", "")
        raw_sha = snapshot_sha256 if snapshot_sha256 is not None else self._env.get("SNAPSHOT_SHA256")
        self.snapshot_path: Path | None = Path(raw_path) if str(raw_path).strip() else None
        cleaned_url = str(raw_url).strip()
        self.snapshot_url: str = _validate_snapshot_https_url(cleaned_url) if cleaned_url else ""
        self.snapshot_sha256: str | None = _normalize_snapshot_sha256(raw_sha)
        self.max_download_bytes: int = _validate_finite_int(max_download_bytes, "max_download_bytes")
        self.max_decompressed_bytes: int = _validate_finite_int(max_decompressed_bytes, "max_decompressed_bytes")
        if self.max_download_bytes <= 0:
            raise ValueError("max_download_bytes must be positive")
        if self.max_decompressed_bytes <= 0:
            raise ValueError("max_decompressed_bytes must be positive")
        self.r2_object_key = r2_object_key
        self._transport = transport

        if ttl_seconds is None:
            env_ttl = str(self._env.get("SNAPSHOT_TTL_SECONDS") or "").strip()
            self.ttl_seconds = float(env_ttl) if env_ttl else 3600.0
        else:
            self.ttl_seconds = float(ttl_seconds)

        if cache_dir is not None:
            self._cache_dir = Path(cache_dir)
            self._cache_dir.mkdir(parents=True, exist_ok=True)
        else:
            self._cache_dir = Path(tempfile.mkdtemp(prefix="ats_snapshot_cache_"))

        # Validate R2 env fail-fast immediately when SNAPSHOT_PATH/URL are not configured
        self._r2_cfg: dict[str, str] | None = None
        if self.snapshot_path is None and not self.snapshot_url:
            self._r2_cfg = resolve_r2_env(self._env)

        self._lock = asyncio.Lock()
        self._active_db_path: Path | None = None
        self._active_sha256: str = ""
        self._loaded_at: float = 0.0
        self._load_count: int = 0
        self._managed_temp_paths: set[Path] = set()

    @property
    def active_db_path(self) -> Path | None:
        return self._active_db_path

    @property
    def active_sha256(self) -> str:
        return self._active_sha256

    @property
    def load_count(self) -> int:
        return self._load_count

    @property
    def managed_temp_paths(self) -> frozenset[Path]:
        return frozenset(self._managed_temp_paths)

    def _is_fresh(self) -> bool:
        if self._active_db_path is None or not self._active_db_path.exists():
            return False
        if self.ttl_seconds <= 0:
            return False
        return (time.monotonic() - self._loaded_at) < self.ttl_seconds

    def _cleanup_old_temp_files(self, keep_path: Path | None) -> None:
        for old_path in list(self._managed_temp_paths):
            if old_path == keep_path:
                continue
            try:
                old_path.unlink(missing_ok=True)
                self._managed_temp_paths.discard(old_path)
            except PermissionError:
                # Windows WinError 32: another reader holds mode=ro handle; retry lazily next rotation
                pass
            except OSError:
                pass

    def _verify_expected_sha256(self, actual_sha: str) -> None:
        if self.snapshot_sha256 is not None and actual_sha.lower() != self.snapshot_sha256:
            raise ValueError(
                f"SNAPSHOT_SHA256 mismatch: expected {self.snapshot_sha256}, got {actual_sha}"
            )

    def _materialize_immutable_sqlite(self, raw_file: Path, source_sha256: str) -> Path:
        ts_ns = time.time_ns()
        immutable = self._cache_dir / f"jobs_{source_sha256[:12]}_{ts_ns}_{uuid.uuid4().hex[:8]}.sqlite"
        try:
            total_written = 0
            if _is_gzip_file(raw_file):
                with gzip.open(raw_file, "rb") as f_in, immutable.open("wb") as f_out:
                    while True:
                        chunk = f_in.read(65_536)
                        if not chunk:
                            break
                        total_written += len(chunk)
                        if total_written > self.max_decompressed_bytes:
                            raise ValueError(
                                f"Decompressed snapshot exceeded max_decompressed_bytes={self.max_decompressed_bytes}"
                            )
                        f_out.write(chunk)
            else:
                with raw_file.open("rb") as f_in, immutable.open("wb") as f_out:
                    while True:
                        chunk = f_in.read(65_536)
                        if not chunk:
                            break
                        total_written += len(chunk)
                        if total_written > self.max_decompressed_bytes:
                            raise ValueError(
                                f"Snapshot exceeded max_decompressed_bytes={self.max_decompressed_bytes}"
                            )
                        f_out.write(chunk)
            _verify_snapshot_schema(immutable)
        except BaseException:
            immutable.unlink(missing_ok=True)
            raise
        self._managed_temp_paths.add(immutable)
        return immutable

    async def _load_source_once(self) -> None:
        # Priority 1: SNAPSHOT_PATH
        if self.snapshot_path is not None:
            if not self.snapshot_path.exists():
                raise FileNotFoundError(f"SNAPSHOT_PATH not found: {self.snapshot_path}")
            src_sha = await asyncio.to_thread(_sha256_file, self.snapshot_path)
            self._verify_expected_sha256(src_sha)
            if self._active_db_path is not None and self._active_db_path.exists() and src_sha == self._active_sha256:
                self._loaded_at = time.monotonic()
                return
            is_gz = await asyncio.to_thread(_is_gzip_file, self.snapshot_path)
            if not is_gz:
                # Direct user .sqlite file: open read-only, NEVER register in _managed_temp_paths
                await asyncio.to_thread(_verify_snapshot_schema, self.snapshot_path)
                new_path = self.snapshot_path.resolve()
                self._active_db_path = new_path
                self._active_sha256 = src_sha
                self._loaded_at = time.monotonic()
                self._load_count += 1
                self._cleanup_old_temp_files(new_path)
                return

            new_path = await asyncio.to_thread(self._materialize_immutable_sqlite, self.snapshot_path, src_sha)
            self._active_db_path = new_path
            self._active_sha256 = src_sha
            self._loaded_at = time.monotonic()
            self._load_count += 1
            self._cleanup_old_temp_files(new_path)
            return

        # Priority 2: SNAPSHOT_URL
        if self.snapshot_url:
            validated_url = _validate_snapshot_https_url(self.snapshot_url)
            tmp_dl = self._cache_dir / f"download_{time.time_ns()}_{uuid.uuid4().hex[:8]}.bin"
            try:
                async with httpx.AsyncClient(
                    transport=self._transport,
                    timeout=httpx.Timeout(60.0),
                    follow_redirects=True,
                    event_hooks={"request": [_validate_https_request]},
                ) as client:
                    async with client.stream("GET", validated_url) as resp:
                        resp.raise_for_status()
                        cl_header = resp.headers.get("content-length")
                        if cl_header:
                            try:
                                content_len = int(cl_header)
                            except ValueError:
                                content_len = -1
                            if content_len > self.max_download_bytes:
                                raise ValueError(
                                    f"Snapshot download Content-Length {content_len} "
                                    f"exceeds max_download_bytes={self.max_download_bytes}"
                                )
                        digest = hashlib.sha256()
                        total_dl = 0
                        with tmp_dl.open("wb") as f_out:
                            async for chunk in resp.aiter_bytes(65_536):
                                total_dl += len(chunk)
                                if total_dl > self.max_download_bytes:
                                    raise ValueError(
                                        f"Snapshot download exceeded max_download_bytes={self.max_download_bytes}"
                                    )
                                f_out.write(chunk)
                                digest.update(chunk)
                src_sha = digest.hexdigest()
                self._verify_expected_sha256(src_sha)
                if self._active_db_path is not None and self._active_db_path.exists() and src_sha == self._active_sha256:
                    self._loaded_at = time.monotonic()
                    return
                new_path = await asyncio.to_thread(self._materialize_immutable_sqlite, tmp_dl, src_sha)
                self._active_db_path = new_path
                self._active_sha256 = src_sha
                self._loaded_at = time.monotonic()
                self._load_count += 1
                self._cleanup_old_temp_files(new_path)
                return
            finally:
                tmp_dl.unlink(missing_ok=True)

        # Priority 3: R2_* unified L194 fail-fast rule
        r2_cfg = resolve_r2_env(self._env) if self._r2_cfg is None else self._r2_cfg
        if r2_cfg is None:
            raise FileNotFoundError(
                "No snapshot source configured. Set SNAPSHOT_PATH, SNAPSHOT_URL, or all 4 required R2_* env vars."
            )
        adapter = R2StorageAdapter(
            account_id=r2_cfg["R2_ACCOUNT_ID"],
            access_key=r2_cfg["R2_ACCESS_KEY_ID"],
            secret_key=r2_cfg["R2_SECRET_ACCESS_KEY"],
            bucket=r2_cfg["R2_BUCKET_NAME"],
            prefix=r2_cfg["R2_PREFIX"],
            transport=self._transport,
        )
        tmp_dl = self._cache_dir / f"r2_download_{time.time_ns()}_{uuid.uuid4().hex[:8]}.bin"
        try:
            await adapter.get_file(self.r2_object_key, tmp_dl, max_bytes=self.max_download_bytes)
            src_sha = await asyncio.to_thread(_sha256_file, tmp_dl)
            self._verify_expected_sha256(src_sha)
            if self._active_db_path is not None and self._active_db_path.exists() and src_sha == self._active_sha256:
                self._loaded_at = time.monotonic()
                return
            new_path = await asyncio.to_thread(self._materialize_immutable_sqlite, tmp_dl, src_sha)
            self._active_db_path = new_path
            self._active_sha256 = src_sha
            self._loaded_at = time.monotonic()
            self._load_count += 1
            self._cleanup_old_temp_files(new_path)
        finally:
            tmp_dl.unlink(missing_ok=True)

    async def get_db_path(self) -> Path:
        """Return active read-only SQLite path with single-flight TTL reload and failure preservation."""
        if self._is_fresh():
            assert self._active_db_path is not None
            return self._active_db_path

        async with self._lock:
            if self._is_fresh():
                assert self._active_db_path is not None
                return self._active_db_path
            try:
                await self._load_source_once()
            except Exception as exc:
                if self._active_db_path is not None and self._active_db_path.exists():
                    logger.warning("Snapshot reload failed (%s); preserving previous snapshot %s", exc, self._active_db_path)
                    self._loaded_at = time.monotonic()
                    return self._active_db_path
                raise
            assert self._active_db_path is not None
            return self._active_db_path

    def open_connection(self, db_path: Path) -> sqlite3.Connection:
        """Open a short-lived read-only connection against db_path."""
        return open_readonly_connection(db_path)


def _norm_str_list(val: Sequence[str] | str | None, *, lower: bool = False) -> list[str]:
    if not val:
        return []
    items = [val] if isinstance(val, str) else list(val)
    out: list[str] = []
    for item in items:
        s = str(item or "").strip()
        if not s:
            continue
        out.append(s.lower() if lower else s)
    return out


class SnapshotQueryEngine:
    """Fast read-only query engine over the 25-column SQLite+FTS5 snapshot."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)

    def _build_where(
        self,
        *,
        company_slugs: Sequence[str] | None,
        ats: Sequence[str] | str | None,
        workplace_types: Sequence[str] | str | None,
        is_remote: bool | int | None,
        departments: Sequence[str] | str | None,
        seniorities: Sequence[str] | str | None,
        min_salary_usd: int | float | None,
        location_contains: str | None,
        posted_within_hours: int | float | None,
        new_since: str | None,
    ) -> tuple[list[str], list[Any]]:
        clauses: list[str] = []
        params: list[Any] = []

        slugs_norm = _norm_str_list(company_slugs, lower=True)
        if slugs_norm:
            ph = ", ".join("?" for _ in slugs_norm)
            clauses.append(f"j.company_slug IN ({ph})")
            params.extend(slugs_norm)

        ats_norm = _norm_str_list(ats, lower=True)
        if ats_norm:
            ph = ", ".join("?" for _ in ats_norm)
            clauses.append(f"j.ats IN ({ph})")
            params.extend(ats_norm)

        wp_norm = _norm_str_list(workplace_types, lower=True)
        if wp_norm:
            ph = ", ".join("?" for _ in wp_norm)
            clauses.append(f"j.workplace_type IN ({ph})")
            params.extend(wp_norm)

        if is_remote is not None:
            clauses.append("j.is_remote = ?")
            params.append(1 if bool(is_remote) else 0)

        depts_norm = _norm_str_list(departments, lower=True)
        if depts_norm:
            sub = " OR ".join("LOWER(j.department) LIKE ? ESCAPE '\\'" for _ in depts_norm)
            clauses.append(f"({sub})")
            params.extend(f"%{_escape_like(d)}%" for d in depts_norm)

        sen_norm = _norm_str_list(seniorities, lower=True)
        if sen_norm:
            ph = ", ".join("?" for _ in sen_norm)
            clauses.append(f"LOWER(j.seniority) IN ({ph})")
            params.extend(sen_norm)

        if min_salary_usd is not None:
            clauses.append(
                "j.salary_currency = 'USD' AND j.salary_period = 'yearly' "
                "AND COALESCE(j.salary_max, j.salary_min) >= ?"
            )
            params.append(_validate_finite_int(min_salary_usd, "min_salary_usd"))

        if location_contains and str(location_contains).strip():
            clauses.append("LOWER(j.location) LIKE ? ESCAPE '\\'")
            params.append(f"%{_escape_like(str(location_contains).strip().lower())}%")

        if posted_within_hours is not None:
            clamped = clamp_hours(posted_within_hours)
            cutoff = (datetime.now(timezone.utc) - timedelta(hours=clamped)).strftime("%Y-%m-%dT%H:%M:%SZ")
            clauses.append("COALESCE(NULLIF(j.published_at, ''), j.first_seen_at) >= ?")
            params.append(cutoff)

        if new_since is not None and str(new_since).strip():
            new_since_utc = normalize_utc_iso(str(new_since))
            clauses.append("j.first_seen_at >= ?")
            params.append(new_since_utc)

        return clauses, params

    def _order_by(self, sort_by: str, *, used_fts: bool) -> str:
        s = sort_by if sort_by in _VALID_SORT_BY else "newest"
        if s == "salary_desc":
            return _SALARY_DESC_ORDER
        if s == "relevance" and used_fts:
            return "bm25(jobs_fts) ASC, j.job_uid ASC"
        return _NEWEST_ORDER

    def _execute_search_with_mode(
        self,
        conn: sqlite3.Connection,
        *,
        query_text: str,
        use_fts: bool,
        base_clauses: list[str],
        base_params: list[Any],
        sort_by: str,
        exclude_set: set[str],
        limit: int,
        offset: int,
    ) -> list[dict[str, Any]]:
        clauses = list(base_clauses)
        params = list(base_params)
        cols = ", ".join(f"j.{c}" for c in JOB_COLUMNS)

        if query_text and use_fts:
            fts_q = sanitize_fts5_query(query_text)
            from_sql = "jobs_fts JOIN jobs j ON j.rowid = jobs_fts.rowid"
            clauses.append("jobs_fts MATCH ?")
            params.append(fts_q)
            order_sql = self._order_by(sort_by, used_fts=True)
        elif query_text:
            from_sql = "jobs j"
            tokens = [t.strip().lower() for t in _FTS_SPLIT_RE.split(query_text) if t.strip()]
            for tok in tokens:
                like_val = f"%{_escape_like(tok)}%"
                clauses.append(
                    "("
                    "LOWER(j.title) LIKE ? ESCAPE '\\' OR LOWER(j.company_name) LIKE ? ESCAPE '\\' OR "
                    "LOWER(j.department) LIKE ? ESCAPE '\\' OR LOWER(j.location) LIKE ? ESCAPE '\\' OR "
                    "LOWER(j.tech_tags) LIKE ? ESCAPE '\\' OR LOWER(j.summary_snippet) LIKE ? ESCAPE '\\'"
                    ")"
                )
                params.extend([like_val] * 6)
            order_sql = self._order_by(sort_by, used_fts=False)
        else:
            from_sql = "jobs j"
            order_sql = self._order_by(sort_by, used_fts=False)

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"SELECT {cols} FROM {from_sql} {where_sql} ORDER BY {order_sql} LIMIT ? OFFSET ?"

        if not exclude_set:
            rows = conn.execute(sql, [*params, limit, offset]).fetchall()
            return [dict(r) for r in rows]

        # Stream in bounded batches applying Python set exclusion (avoids SQLITE_MAX_VARIABLE_NUMBER)
        results: list[dict[str, Any]] = []
        skipped = 0
        db_offset = 0
        batch_size = max(100, min(500, limit * 2 if limit > 0 else 100))
        while len(results) < limit:
            rows = conn.execute(sql, [*params, batch_size, db_offset]).fetchall()
            if not rows:
                break
            db_offset += len(rows)
            for row in rows:
                if row["job_uid"] in exclude_set:
                    continue
                if skipped < offset:
                    skipped += 1
                    continue
                results.append(dict(row))
                if len(results) >= limit:
                    break
            if len(rows) < batch_size:
                break
        return results

    def search_jobs(
        self,
        *,
        query: str | None = None,
        company_slugs: Sequence[str] | None = None,
        companySlugs: Sequence[str] | None = None,
        ats: Sequence[str] | str | None = None,
        workplace_types: Sequence[str] | str | None = None,
        workplaceTypes: Sequence[str] | str | None = None,
        is_remote: bool | int | None = None,
        isRemote: bool | int | None = None,
        departments: Sequence[str] | str | None = None,
        seniorities: Sequence[str] | str | None = None,
        min_salary_usd: int | float | None = None,
        minSalaryUsd: int | float | None = None,
        location_contains: str | None = None,
        locationContains: str | None = None,
        posted_within_hours: int | float | None = None,
        postedWithinHours: int | float | None = None,
        new_since: str | None = None,
        newSince: str | None = None,
        sort_by: str | None = None,
        sortBy: str | None = None,
        exclude_job_uids: Iterable[str] | None = None,
        excludeJobUids: Iterable[str] | None = None,
        limit: int = 25,
        offset: int = 0,
    ) -> list[dict[str, Any]]:
        """Query jobs with FTS5 + LIKE fallback, deterministic job_uid tie-breakers, and Python set diff."""
        c_slugs = companySlugs if companySlugs is not None else company_slugs
        w_types = workplaceTypes if workplaceTypes is not None else workplace_types
        remote_v = isRemote if isRemote is not None else is_remote
        min_sal = minSalaryUsd if minSalaryUsd is not None else min_salary_usd
        loc_c = locationContains if locationContains is not None else location_contains
        posted_h = postedWithinHours if postedWithinHours is not None else posted_within_hours
        ns_val = newSince if newSince is not None else new_since
        s_by = (sortBy if sortBy is not None else sort_by) or "newest"
        ex_uids = excludeJobUids if excludeJobUids is not None else exclude_job_uids

        validate_query_bounds(
            query=query,
            company_slugs=c_slugs,
            ats=ats,
            workplace_types=w_types,
            departments=departments,
            seniorities=seniorities,
            location_contains=loc_c,
        )
        lim = max(0, _validate_finite_int(limit, "limit"))
        off = max(0, _validate_finite_int(offset, "offset"))
        if min_sal is not None:
            min_sal = _validate_finite_int(min_sal, "min_salary_usd")
        if lim == 0:
            return []

        exclude_set = set(ex_uids) if ex_uids else set()
        base_clauses, base_params = self._build_where(
            company_slugs=c_slugs,
            ats=ats,
            workplace_types=w_types,
            is_remote=remote_v,
            departments=departments,
            seniorities=seniorities,
            min_salary_usd=min_sal,
            location_contains=loc_c,
            posted_within_hours=posted_h,
            new_since=ns_val,
        )
        q_text = str(query or "").strip()

        conn = open_readonly_connection(self.db_path)
        try:
            if q_text:
                try:
                    return self._execute_search_with_mode(
                        conn,
                        query_text=q_text,
                        use_fts=True,
                        base_clauses=base_clauses,
                        base_params=base_params,
                        sort_by=s_by,
                        exclude_set=exclude_set,
                        limit=lim,
                        offset=off,
                    )
                except sqlite3.OperationalError as exc:
                    logger.debug("FTS5 query failed (%s); falling back to LIKE", exc)
                    return self._execute_search_with_mode(
                        conn,
                        query_text=q_text,
                        use_fts=False,
                        base_clauses=base_clauses,
                        base_params=base_params,
                        sort_by=s_by,
                        exclude_set=exclude_set,
                        limit=lim,
                        offset=off,
                    )
            return self._execute_search_with_mode(
                conn,
                query_text="",
                use_fts=False,
                base_clauses=base_clauses,
                base_params=base_params,
                sort_by=s_by,
                exclude_set=exclude_set,
                limit=lim,
                offset=off,
            )
        finally:
            conn.close()

    def search_jobs_like_fallback(
        self,
        *,
        query: str,
        sort_by: str = "relevance",
        limit: int = 25,
        offset: int = 0,
    ) -> list[dict[str, Any]]:
        """Explicit LIKE fallback helper (verifies relevance -> newest fallback)."""
        validate_query_bounds(query=query)
        lim = max(0, _validate_finite_int(limit, "limit"))
        off = max(0, _validate_finite_int(offset, "offset"))
        if lim == 0:
            return []
        conn = open_readonly_connection(self.db_path)
        try:
            return self._execute_search_with_mode(
                conn,
                query_text=query.strip(),
                use_fts=False,
                base_clauses=[],
                base_params=[],
                sort_by=sort_by,
                exclude_set=set(),
                limit=lim,
                offset=off,
            )
        finally:
            conn.close()

    def query_companies(
        self,
        *,
        query: str = "",
        ats: str = "",
        min_jobs: int = 1,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        """Query tracked companies table ordered by active_jobs DESC, company_slug ASC."""
        validate_query_bounds(query=query, ats=ats)
        min_j = max(0, _validate_finite_int(min_jobs, "min_jobs"))
        lim = max(1, min(50, _validate_finite_int(limit, "limit")))
        clauses = ["active_jobs >= ?"]
        params: list[Any] = [min_j]
        if ats.strip():
            clauses.append("ats = ?")
            params.append(ats.strip().lower())
        if query.strip():
            like = f"%{_escape_like(query.strip().lower())}%"
            clauses.append(
                "(LOWER(company_name) LIKE ? ESCAPE '\\' OR LOWER(company_slug) LIKE ? ESCAPE '\\' "
                "OR LOWER(industries) LIKE ? ESCAPE '\\')"
            )
            params.extend([like, like, like])
        sql = (
            "SELECT company_slug, ats, region, api_slug, company_name, active_jobs, "
            "yc_batch, industries, website, last_synced_at "
            f"FROM companies WHERE {' AND '.join(clauses)} "
            "ORDER BY active_jobs DESC, company_slug ASC LIMIT ?"
        )
        conn = open_readonly_connection(self.db_path)
        try:
            rows = conn.execute(sql, [*params, lim]).fetchall()
            return [dict(r) for r in rows]
        finally:
            conn.close()

    def get_snapshot_stats(self) -> dict[str, Any]:
        """Return lightweight summary stats for /health and readiness inspection."""
        conn = open_readonly_connection(self.db_path)
        try:
            total_jobs = conn.execute("SELECT COUNT(*) FROM jobs").fetchone()[0]
            total_companies = conn.execute("SELECT COUNT(*) FROM companies").fetchone()[0]
            latest_seen = conn.execute("SELECT MAX(first_seen_at) FROM jobs").fetchone()[0] or ""
            return {
                "total_jobs": int(total_jobs),
                "total_companies": int(total_companies),
                "last_updated_at": str(latest_seen),
            }
        finally:
            conn.close()

    async def search_jobs_async(self, **kwargs: Any) -> list[dict[str, Any]]:
        """Async wrapper around search_jobs() executed off the event loop."""
        return await asyncio.to_thread(self.search_jobs, **kwargs)

    async def query_companies_async(
        self,
        *,
        query: str = "",
        ats: str = "",
        min_jobs: int = 1,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        """Async wrapper around query_companies() executed off the event loop."""
        return await asyncio.to_thread(
            self.query_companies,
            query=query,
            ats=ats,
            min_jobs=min_jobs,
            limit=limit,
        )

    async def get_snapshot_stats_async(self) -> dict[str, Any]:
        """Async wrapper around get_snapshot_stats() executed off the event loop."""
        return await asyncio.to_thread(self.get_snapshot_stats)
