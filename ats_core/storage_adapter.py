"""LocalFS and Cloudflare R2 (S3 SigV4, 2-pass chunked SHA-256) storage adapters.

Zero boto3 dependency: uses Python stdlib (hmac, hashlib, datetime, pathlib) + httpx.
Internal modules in shared/ats_core MUST use relative imports only.
"""
from __future__ import annotations

import hashlib
import hmac
import os
import re
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, AsyncIterator, Mapping
from urllib.parse import quote

import httpx

CHUNK_SIZE = 65_536  # 64 KB
R2_ACCOUNT_ID_RE = re.compile(r"\A[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
R2_REQUIRED_ENV_VARS: tuple[str, ...] = (
    "R2_ACCOUNT_ID",
    "R2_ACCESS_KEY_ID",
    "R2_SECRET_ACCESS_KEY",
    "R2_BUCKET_NAME",
)
R2_ALL_ENV_VARS: tuple[str, ...] = (*R2_REQUIRED_ENV_VARS, "R2_PREFIX")


def _make_temp_path(dest: Path) -> Path:
    return dest.with_name(f"{dest.name}.{os.getpid()}.{uuid.uuid4().hex[:8]}.tmp")


def _normalize_object_key(key: str) -> str:
    if not isinstance(key, str) or not key or key.startswith(("/", "\\")):
        raise ValueError(f"Invalid storage key={key!r}")
    normalized = key.replace("\\", "/")
    parts = normalized.split("/")
    if any(p in ("", ".", "..") for p in parts):
        raise ValueError(f"Unsafe storage key={key!r}")
    return "/".join(parts)


def resolve_r2_env(environ: Mapping[str, str] | None = None) -> dict[str, str] | None:
    """Resolve R2 environment variables using unified fail-fast semantics.

    - If NONE of the 5 R2_* variables are non-empty: return None (LocalFS mode).
    - If ANY of the 5 R2_* variables is non-empty: require all 4 mandatory keys;
      raise ValueError immediately if any mandatory key is missing or blank.
    """
    env = os.environ if environ is None else environ
    values = {name: str(env.get(name) or "").strip() for name in R2_ALL_ENV_VARS}
    if not any(values.values()):
        return None
    missing = [name for name in R2_REQUIRED_ENV_VARS if not values[name]]
    if missing:
        raise ValueError(
            f"Incomplete R2 configuration: missing required env var(s) {', '.join(missing)}. "
            "Set all 4 required R2_* vars or leave all 5 R2_* vars unset for LocalFS fallback."
        )
    return values


def _sha256_file_and_size(path: Path, chunk_size: int = CHUNK_SIZE) -> tuple[str, int]:
    digest = hashlib.sha256()
    total = 0
    with path.open("rb") as f:
        while True:
            chunk = f.read(chunk_size)
            if not chunk:
                break
            digest.update(chunk)
            total += len(chunk)
    return digest.hexdigest(), total


async def _iter_file_chunks(path: Path, chunk_size: int = CHUNK_SIZE) -> AsyncIterator[bytes]:
    with path.open("rb") as f:
        while True:
            chunk = f.read(chunk_size)
            if not chunk:
                break
            yield chunk


def _hmac_sha256(key: bytes, msg: str) -> bytes:
    return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()


def _derive_signing_key(secret_key: str, date_stamp: str, region: str, service: str) -> bytes:
    k_date = _hmac_sha256(("AWS4" + secret_key).encode("utf-8"), date_stamp)
    k_region = _hmac_sha256(k_date, region)
    k_service = _hmac_sha256(k_region, service)
    return _hmac_sha256(k_service, "aws4_request")


class LocalStorageAdapter:
    """Atomic local filesystem storage adapter (.tmp -> os.replace)."""

    def __init__(self, base_dir: str | Path) -> None:
        self.base_dir = Path(base_dir)
        self.base_dir.mkdir(parents=True, exist_ok=True)

    def _resolve_path(self, key: str) -> Path:
        norm = _normalize_object_key(key)
        resolved_base = self.base_dir.resolve()
        target = (resolved_base / norm).resolve()
        try:
            target.relative_to(resolved_base)
        except ValueError as exc:
            raise ValueError(f"Storage key escapes base_dir: {key!r}") from exc
        return target

    async def put_file(self, key: str, local_path: str | Path, *, content_type: str | None = None) -> dict[str, Any]:
        del content_type  # Unused for LocalFS
        src = Path(local_path)
        if not src.exists():
            raise FileNotFoundError(f"Source file not found: {src}")
        dest = self._resolve_path(key)
        dest.parent.mkdir(parents=True, exist_ok=True)
        tmp = _make_temp_path(dest)
        digest = hashlib.sha256()
        total = 0
        try:
            with src.open("rb") as f_in, tmp.open("wb") as f_out:
                while True:
                    chunk = f_in.read(CHUNK_SIZE)
                    if not chunk:
                        break
                    f_out.write(chunk)
                    digest.update(chunk)
                    total += len(chunk)
            os.replace(tmp, dest)
        except BaseException:
            tmp.unlink(missing_ok=True)
            raise
        return {"key": _normalize_object_key(key), "sha256": digest.hexdigest(), "size_bytes": total}

    async def get_file(self, key: str, dest_path: str | Path) -> Path:
        src = self._resolve_path(key)
        if not src.exists():
            raise FileNotFoundError(f"Local storage object not found: {key}")
        dest = Path(dest_path)
        dest.parent.mkdir(parents=True, exist_ok=True)
        tmp = _make_temp_path(dest)
        try:
            with src.open("rb") as f_in, tmp.open("wb") as f_out:
                while True:
                    chunk = f_in.read(CHUNK_SIZE)
                    if not chunk:
                        break
                    f_out.write(chunk)
            os.replace(tmp, dest)
        except BaseException:
            tmp.unlink(missing_ok=True)
            raise
        return dest

    async def put_bytes(self, key: str, data: bytes, *, content_type: str | None = None) -> dict[str, Any]:
        del content_type
        dest = self._resolve_path(key)
        dest.parent.mkdir(parents=True, exist_ok=True)
        tmp = _make_temp_path(dest)
        try:
            tmp.write_bytes(data)
            os.replace(tmp, dest)
        except BaseException:
            tmp.unlink(missing_ok=True)
            raise
        return {
            "key": _normalize_object_key(key),
            "sha256": hashlib.sha256(data).hexdigest(),
            "size_bytes": len(data),
        }

    async def get_bytes(self, key: str) -> bytes:
        src = self._resolve_path(key)
        if not src.exists():
            raise FileNotFoundError(f"Local storage object not found: {key}")
        return src.read_bytes()

    async def exists(self, key: str) -> bool:
        return self._resolve_path(key).exists()


class R2StorageAdapter:
    """Cloudflare R2 adapter using AWS Signature V4 (region='auto', service='s3').

    put_file() performs 2-pass 64KB chunked file hashing so x-amz-content-sha256
    and Content-Length are exact without loading large snapshots into RAM.
    """

    REGION = "auto"
    SERVICE = "s3"

    def __init__(
        self,
        account_id: str,
        access_key: str,
        secret_key: str,
        bucket: str,
        prefix: str = "",
        *,
        transport: httpx.AsyncBaseTransport | None = None,
        timeout: float = 60.0,
    ) -> None:
        if not account_id or not access_key or not secret_key or not bucket:
            raise ValueError("R2 account_id, access_key, secret_key, and bucket are all required")
        acct_norm = account_id.strip().lower()
        if R2_ACCOUNT_ID_RE.fullmatch(acct_norm) is None:
            raise ValueError(f"Invalid R2 account_id={account_id!r}")
        self.account_id = acct_norm
        self.access_key = access_key.strip()
        self.secret_key = secret_key.strip()
        self.bucket = bucket.strip()
        cleaned_prefix = prefix.strip().strip("/").replace("\\", "/")
        self.prefix = _normalize_object_key(cleaned_prefix) if cleaned_prefix else ""
        self.host = f"{self.account_id}.r2.cloudflarestorage.com"
        self.endpoint_base = f"https://{self.host}"
        self._transport = transport
        self._timeout = timeout

    def full_key(self, key: str) -> str:
        norm = _normalize_object_key(key)
        return f"{self.prefix}/{norm}" if self.prefix else norm

    def canonical_uri(self, full_key: str) -> str:
        quoted_bucket = quote(self.bucket, safe="-_.~")
        quoted_key = quote(full_key, safe="/-_.~")
        return f"/{quoted_bucket}/{quoted_key}"

    def build_sigv4_headers(
        self,
        method: str,
        full_key: str,
        payload_sha256: str,
        *,
        content_length: int | None = None,
        content_type: str | None = None,
        amz_dt: datetime | None = None,
    ) -> dict[str, str]:
        """Build AWS SigV4 signed headers for Cloudflare R2 S3-compatible requests."""
        now = amz_dt.astimezone(timezone.utc) if amz_dt else datetime.now(timezone.utc)
        amz_date = now.strftime("%Y%m%dT%H%M%SZ")
        date_stamp = now.strftime("%Y%m%d")

        canonical_headers_map: dict[str, str] = {
            "host": self.host,
            "x-amz-content-sha256": payload_sha256,
            "x-amz-date": amz_date,
        }
        if content_type:
            canonical_headers_map["content-type"] = content_type.strip()

        sorted_names = sorted(canonical_headers_map.keys())
        canonical_headers = "".join(f"{k}:{canonical_headers_map[k]}\n" for k in sorted_names)
        signed_headers = ";".join(sorted_names)

        canonical_request = "\n".join(
            [
                method.upper(),
                self.canonical_uri(full_key),
                "",  # empty canonical query string
                canonical_headers,
                signed_headers,
                payload_sha256,
            ]
        )
        canonical_request_hash = hashlib.sha256(canonical_request.encode("utf-8")).hexdigest()
        credential_scope = f"{date_stamp}/{self.REGION}/{self.SERVICE}/aws4_request"
        string_to_sign = "\n".join(
            [
                "AWS4-HMAC-SHA256",
                amz_date,
                credential_scope,
                canonical_request_hash,
            ]
        )
        signing_key = _derive_signing_key(self.secret_key, date_stamp, self.REGION, self.SERVICE)
        signature = hmac.new(signing_key, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()

        headers = {
            "Host": self.host,
            "x-amz-date": amz_date,
            "x-amz-content-sha256": payload_sha256,
            "Authorization": (
                f"AWS4-HMAC-SHA256 Credential={self.access_key}/{credential_scope}, "
                f"SignedHeaders={signed_headers}, Signature={signature}"
            ),
        }
        if content_type:
            headers["Content-Type"] = content_type.strip()
        if content_length is not None:
            headers["Content-Length"] = str(content_length)
        return headers

    def _client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(
            transport=self._transport,
            timeout=httpx.Timeout(self._timeout),
            follow_redirects=False,
        )

    async def put_file(
        self,
        key: str,
        local_path: str | Path,
        *,
        content_type: str | None = "application/octet-stream",
    ) -> dict[str, Any]:
        """Upload a local file via 2-pass 64KB chunked SHA-256 streaming PUT."""
        src = Path(local_path)
        if not src.exists():
            raise FileNotFoundError(f"Source file not found: {src}")
        fkey = self.full_key(key)
        # Pass 1: compute SHA-256 & exact byte length in 64KB chunks
        sha256_hex, size_bytes = _sha256_file_and_size(src)
        headers = self.build_sigv4_headers(
            "PUT",
            fkey,
            sha256_hex,
            content_length=size_bytes,
            content_type=content_type,
        )
        url = f"{self.endpoint_base}{self.canonical_uri(fkey)}"
        # Pass 2: stream 64KB chunks
        async with self._client() as client:
            resp = await client.put(url, headers=headers, content=_iter_file_chunks(src))
            resp.raise_for_status()
        return {"key": fkey, "sha256": sha256_hex, "size_bytes": size_bytes}

    async def get_file(
        self,
        key: str,
        dest_path: str | Path,
        *,
        max_bytes: int | None = None,
    ) -> Path:
        """Stream an object from R2 into dest_path atomically (.tmp -> os.replace)."""
        if max_bytes is not None:
            if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes <= 0:
                raise ValueError(f"max_bytes must be a positive integer, got {max_bytes!r}")
        fkey = self.full_key(key)
        empty_sha = hashlib.sha256(b"").hexdigest()
        headers = self.build_sigv4_headers("GET", fkey, empty_sha)
        url = f"{self.endpoint_base}{self.canonical_uri(fkey)}"
        dest = Path(dest_path)
        dest.parent.mkdir(parents=True, exist_ok=True)
        tmp = _make_temp_path(dest)

        try:
            async with self._client() as client:
                async with client.stream("GET", url, headers=headers) as resp:
                    if resp.status_code == 404:
                        raise FileNotFoundError(f"R2 object not found: {fkey}")
                    resp.raise_for_status()
                    if max_bytes is not None:
                        cl_header = resp.headers.get("content-length")
                        if cl_header:
                            try:
                                content_len = int(cl_header)
                            except ValueError:
                                content_len = -1
                            if content_len > max_bytes:
                                raise ValueError(
                                    f"R2 object {fkey} Content-Length {content_len} exceeds max_bytes={max_bytes}"
                                )
                    total = 0
                    with tmp.open("wb") as f_out:
                        async for chunk in resp.aiter_bytes(CHUNK_SIZE):
                            total += len(chunk)
                            if max_bytes is not None and total > max_bytes:
                                raise ValueError(
                                    f"R2 object {fkey} download exceeded max_bytes={max_bytes} (received {total} bytes)"
                                )
                            f_out.write(chunk)
            os.replace(tmp, dest)
        except BaseException:
            tmp.unlink(missing_ok=True)
            raise
        return dest

    async def put_bytes(
        self,
        key: str,
        data: bytes,
        *,
        content_type: str | None = "application/octet-stream",
    ) -> dict[str, Any]:
        fkey = self.full_key(key)
        sha256_hex = hashlib.sha256(data).hexdigest()
        headers = self.build_sigv4_headers(
            "PUT",
            fkey,
            sha256_hex,
            content_length=len(data),
            content_type=content_type,
        )
        url = f"{self.endpoint_base}{self.canonical_uri(fkey)}"
        async with self._client() as client:
            resp = await client.put(url, headers=headers, content=data)
            resp.raise_for_status()
        return {"key": fkey, "sha256": sha256_hex, "size_bytes": len(data)}

    async def get_bytes(self, key: str) -> bytes:
        fkey = self.full_key(key)
        empty_sha = hashlib.sha256(b"").hexdigest()
        headers = self.build_sigv4_headers("GET", fkey, empty_sha)
        url = f"{self.endpoint_base}{self.canonical_uri(fkey)}"
        async with self._client() as client:
            resp = await client.get(url, headers=headers)
            if resp.status_code == 404:
                raise FileNotFoundError(f"R2 object not found: {fkey}")
            resp.raise_for_status()
            return resp.content


def create_storage_adapter(
    local_dir: str | Path,
    *,
    environ: Mapping[str, str] | None = None,
    transport: httpx.AsyncBaseTransport | None = None,
) -> LocalStorageAdapter | R2StorageAdapter:
    """Create R2StorageAdapter if any R2_* var is set (fail-fast if partial), else LocalStorageAdapter."""
    r2_cfg = resolve_r2_env(environ)
    if r2_cfg is not None:
        return R2StorageAdapter(
            account_id=r2_cfg["R2_ACCOUNT_ID"],
            access_key=r2_cfg["R2_ACCESS_KEY_ID"],
            secret_key=r2_cfg["R2_SECRET_ACCESS_KEY"],
            bucket=r2_cfg["R2_BUCKET_NAME"],
            prefix=r2_cfg["R2_PREFIX"],
            transport=transport,
        )
    return LocalStorageAdapter(local_dir)
