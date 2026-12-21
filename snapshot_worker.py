#!/usr/bin/env python3
"""Daily ATS snapshot builder worker (Phase 2).

Standalone Public GHA & local worker:
- Imports ONLY from local `ats_core` (never `shared.ats_core`)
- Unified R2 fail-fast storage detection via `create_storage_adapter()`
- `--max-boards N` forces isolated smoke mode (data/smoke/, no R2/original overwrite)
- Cold-start seen_ids missing -> {}; corrupt seen_ids -> Fail-Closed exit 1
- Streaming collection, VACUUM -> FTS5 rebuild -> integrity_check -> gzip
- Fail-Closed publish gate: total_active_boards==0 | success_rate<0.90 | total_jobs==0 | pii_hits>0
"""
from __future__ import annotations

import argparse
import asyncio
import gzip
import json
import os
import sqlite3
import sys
import tempfile
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

WORKER_DIR = Path(__file__).resolve().parent
if str(WORKER_DIR) not in sys.path:
    sys.path.insert(0, str(WORKER_DIR))

from ats_core.ats_clients import ATSClient, ATSClientError, ResponseTooLargeError  # noqa: E402
from ats_core.normalizer import count_pii_hits, normalize_job, normalize_utc_iso  # noqa: E402
from ats_core.snapshot_db import finalize_snapshot_db, init_snapshot_db, insert_jobs, upsert_companies  # noqa: E402
from ats_core.storage_adapter import LocalStorageAdapter, create_storage_adapter  # noqa: E402

GRACE_PERIOD = timedelta(days=7)
MIN_SUCCESS_RATE = 0.90
SCHEMA_VERSION = "1.0"


def _parse_utc(ts: str) -> datetime:
    raw = ts.strip()
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    dt = datetime.fromisoformat(raw)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _extract_raw_jobs(ats: str, payload: Any) -> list[dict[str, Any]]:
    if ats in ("greenhouse", "ashby"):
        if not isinstance(payload, dict):
            return []
        jobs = payload.get("jobs") or []
        return [j for j in jobs if isinstance(j, dict)]
    if isinstance(payload, list):
        return [j for j in payload if isinstance(j, dict)]
    return []


def _encode_seen_ids_gz(seen_ids: dict[str, dict[str, str]]) -> bytes:
    raw = json.dumps(seen_ids, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return gzip.compress(raw, compresslevel=6)


def _decode_seen_ids_gz(data: bytes) -> dict[str, dict[str, str]]:
    parsed = json.loads(gzip.decompress(data).decode("utf-8"))
    if not isinstance(parsed, dict):
        raise ValueError(f"seen_ids.json.gz root must be JSON object, got {type(parsed).__name__}")
    return parsed


async def _load_inputs(
    read_adapter: LocalStorageAdapter | Any,
) -> tuple[dict[str, Any], dict[str, dict[str, str]]]:
    # boards_seed.json: missing or corrupt -> Fail-Closed exit 1
    try:
        seed_bytes = await read_adapter.get_bytes("boards_seed.json")
    except FileNotFoundError as exc:
        raise RuntimeError(f"Missing boards_seed.json: {exc}") from exc
    seed_data = json.loads(seed_bytes.decode("utf-8"))
    if not isinstance(seed_data, dict) or not isinstance(seed_data.get("boards"), list):
        raise RuntimeError("boards_seed.json is invalid (expected object with 'boards' list)")

    # seen_ids.json.gz: missing -> {}; corrupt -> Fail-Closed exit 1
    try:
        seen_bytes = await read_adapter.get_bytes("seen_ids.json.gz")
    except FileNotFoundError:
        print("seen_ids.json.gz not found; cold-start initializing empty seen_ids={}.")
        return seed_data, {}
    try:
        seen_ids = _decode_seen_ids_gz(seen_bytes)
    except Exception as exc:
        raise RuntimeError(f"FAIL-CLOSED: seen_ids.json.gz exists but is corrupted: {exc}") from exc
    return seed_data, seen_ids


async def run_snapshot(args: argparse.Namespace) -> int:
    data_dir = Path(args.data_dir)
    is_smoke = args.max_boards is not None
    if is_smoke:
        output_dir = Path(args.output_dir) if args.output_dir else (data_dir / "smoke")
        output_dir.mkdir(parents=True, exist_ok=True)
        # Smoke mode strictly reads originals locally and isolates writes to output_dir (no R2!)
        read_adapter: Any = LocalStorageAdapter(data_dir)
        write_adapter: Any = LocalStorageAdapter(output_dir)
        print(f"[SMOKE MODE] max_boards={args.max_boards} | read={data_dir} | write={output_dir} (R2 disabled)")
    else:
        # Full mode: unified L194 fail-fast R2 detection
        adapter = create_storage_adapter(data_dir)
        read_adapter = adapter
        write_adapter = adapter
        print(f"[FULL MODE] adapter={type(adapter).__name__} | data_dir={data_dir}")

    try:
        seed_data, prev_seen = await _load_inputs(read_adapter)
    except Exception as exc:
        print(f"ERROR loading inputs: {exc}", file=sys.stderr)
        return 1

    all_boards: list[dict[str, Any]] = [dict(b) for b in seed_data["boards"] if isinstance(b, dict)]
    active_boards = [b for b in all_boards if str(b.get("status") or "active") != "inactive"]
    if is_smoke:
        active_boards = active_boards[: max(0, int(args.max_boards))]

    total_active_boards = len(active_boards)
    if total_active_boards == 0:
        print("FAIL-CLOSED: total_active_boards == 0; aborting publish.", file=sys.stderr)
        return 1

    now_dt = datetime.now(timezone.utc)
    now_utc = normalize_utc_iso(now_dt)
    t_start = time.monotonic()

    # Working seen_ids starts from previous state; we update only in-memory until gate passes
    updated_seen: dict[str, dict[str, str]] = {
        str(k): dict(v) for k, v in prev_seen.items() if isinstance(v, dict)
    }

    succeeded_boards = 0
    failed_boards = 0
    total_jobs = 0
    new_jobs_count = 0
    pii_hits = 0
    company_rows: list[dict[str, Any]] = []
    processed = 0

    db_lock = asyncio.Lock()
    sem = asyncio.Semaphore(32)

    with tempfile.TemporaryDirectory(prefix="ats_snap_build_") as td:
        tmp_db = Path(td) / "jobs_build.sqlite"
        tmp_gz = Path(td) / "jobs_latest.sqlite.gz"
        conn = sqlite3.connect(str(tmp_db))
        init_snapshot_db(conn)

        async def _process_board(client: ATSClient, board: dict[str, Any]) -> None:
            nonlocal succeeded_boards, failed_boards, total_jobs, new_jobs_count, pii_hits, processed
            ats = str(board.get("ats") or "").strip().lower()
            company_slug = str(board.get("company_slug") or "").strip().lower()
            api_slug = str(board.get("api_slug") or company_slug).strip()
            company_name = str(board.get("company_name") or company_slug).strip()
            region = str(board.get("region") or "us").strip().lower()
            if ats in ("greenhouse", "ashby"):
                region = "us"
            industries = board.get("industries") or []
            company_tags = [str(x) for x in industries] if isinstance(industries, list) else str(industries)

            async with sem:
                try:
                    status, payload = await client.fetch_board(
                        ats,
                        api_slug,
                        region=region,
                        include_content=True,
                        include_compensation=True,
                    )
                except (ATSClientError, ResponseTooLargeError, ValueError, Exception) as exc:
                    # Do NOT increment consecutive_404 on 429/5xx/timeouts/errors
                    async with db_lock:
                        failed_boards += 1
                        processed += 1
                        if processed % 100 == 0 or processed == total_active_boards:
                            print(
                                f"  progress {processed}/{total_active_boards} | ok={succeeded_boards} "
                                f"fail={failed_boards} jobs={total_jobs} elapsed={time.monotonic()-t_start:.1f}s"
                            )
                    _ = exc
                    return

                if status in (404, 410):
                    async with db_lock:
                        prev_404 = int(board.get("consecutive_404") or 0) + 1
                        board["consecutive_404"] = prev_404
                        if prev_404 >= 3:
                            board["status"] = "inactive"
                        failed_boards += 1
                        processed += 1
                    return

                if status != 200 or payload is None:
                    async with db_lock:
                        failed_boards += 1
                        processed += 1
                    return

                raw_jobs = _extract_raw_jobs(ats, payload)
                del payload  # Drop large raw wrapper immediately

                normalized_jobs: list[dict[str, Any]] = []
                for raw_job in raw_jobs:
                    if not raw_job.get("id"):
                        continue
                    try:
                        rec = normalize_job(
                            ats,
                            raw_job,
                            company_slug=company_slug,
                            company_name=company_name,
                            region=region,
                            company_tags=company_tags,
                            first_seen_at=now_utc,
                            include_description=False,
                        )
                    except Exception:
                        continue
                    normalized_jobs.append(rec)
                del raw_jobs

                board_pii = count_pii_hits(normalized_jobs)

                async with db_lock:
                    board_new = 0
                    for rec in normalized_jobs:
                        uid = rec["job_uid"]
                        existing_meta = updated_seen.get(uid)
                        if existing_meta and existing_meta.get("first_seen_at"):
                            rec["first_seen_at"] = existing_meta["first_seen_at"]
                            existing_meta["last_seen_at"] = now_utc
                        else:
                            rec["first_seen_at"] = now_utc
                            updated_seen[uid] = {"first_seen_at": now_utc, "last_seen_at": now_utc}
                            board_new += 1

                    inserted = insert_jobs(conn, normalized_jobs)
                    board["consecutive_404"] = 0
                    board["active_jobs"] = inserted
                    board["last_verified_at"] = now_utc
                    company_rows.append(
                        {
                            "company_slug": company_slug,
                            "ats": ats,
                            "region": region,
                            "api_slug": api_slug,
                            "company_name": company_name,
                            "active_jobs": inserted,
                            "yc_batch": str(board.get("yc_batch") or ""),
                            "industries": industries,
                            "website": str(board.get("website") or ""),
                            "last_synced_at": now_utc,
                        }
                    )
                    succeeded_boards += 1
                    total_jobs += inserted
                    new_jobs_count += board_new
                    pii_hits += board_pii
                    processed += 1
                    if processed % 100 == 0 or processed == total_active_boards:
                        print(
                            f"  progress {processed}/{total_active_boards} | ok={succeeded_boards} "
                            f"fail={failed_boards} jobs={total_jobs} new={new_jobs_count} "
                            f"pii={pii_hits} elapsed={time.monotonic()-t_start:.1f}s"
                        )
                del normalized_jobs

        try:
            async with ATSClient(profile="worker") as client:
                tasks = [asyncio.create_task(_process_board(client, b)) for b in active_boards]
                await asyncio.gather(*tasks)

            upsert_companies(conn, company_rows)
        finally:
            conn.close()

        # Prune seen_ids entries older than 7 days
        cutoff_dt = now_dt - GRACE_PERIOD
        pruned_seen: dict[str, dict[str, str]] = {}
        for uid, meta in updated_seen.items():
            last_raw = str(meta.get("last_seen_at") or meta.get("first_seen_at") or "")
            try:
                if _parse_utc(last_raw) >= cutoff_dt:
                    pruned_seen[uid] = {
                        "first_seen_at": str(meta.get("first_seen_at") or now_utc),
                        "last_seen_at": last_raw,
                    }
            except ValueError:
                continue

        success_rate = succeeded_boards / float(total_active_boards) if total_active_boards > 0 else 0.0

        # Finalize SQLite: VACUUM -> FTS5 rebuild -> integrity_check -> gzip
        sha256_hex, size_bytes = finalize_snapshot_db(tmp_db, gz_path=tmp_gz)

        # FAIL-CLOSED PUBLISH GATE
        gate_failures: list[str] = []
        if total_active_boards == 0:
            gate_failures.append("total_active_boards == 0")
        if success_rate < MIN_SUCCESS_RATE:
            gate_failures.append(f"success_rate={success_rate:.4f} < {MIN_SUCCESS_RATE}")
        if total_jobs == 0:
            gate_failures.append("total_jobs == 0")
        if pii_hits > 0:
            gate_failures.append(f"pii_hits={pii_hits} > 0")

        if gate_failures:
            print(
                f"FAIL-CLOSED PUBLISH GATE BLOCKED ({'; '.join(gate_failures)}). "
                "Existing snapshot/seen_ids/meta preserved.",
                file=sys.stderr,
            )
            return 1

        meta_payload = {
            "generated_at": now_utc,
            "snapshot_sha256": sha256_hex,
            "snapshot_size_bytes": int(size_bytes),
            "total_active_boards": int(total_active_boards),
            "succeeded_boards": int(succeeded_boards),
            "failed_boards": int(failed_boards),
            "success_rate": round(success_rate, 6),
            "total_jobs": int(total_jobs),
            "new_jobs_count": int(new_jobs_count),
            "pii_hits": int(pii_hits),
            "schema_version": SCHEMA_VERSION,
        }

        await write_adapter.put_file("jobs_latest.sqlite.gz", tmp_gz, content_type="application/gzip")
        await write_adapter.put_bytes(
            "seen_ids.json.gz",
            _encode_seen_ids_gz(pruned_seen),
            content_type="application/gzip",
        )
        await write_adapter.put_bytes(
            "snapshot_meta.json",
            json.dumps(meta_payload, ensure_ascii=False, indent=2).encode("utf-8"),
            content_type="application/json",
        )
        if not is_smoke:
            seed_out = {
                "generated_at": str(seed_data.get("generated_at") or now_utc),
                "total_active": sum(1 for b in all_boards if str(b.get("status") or "active") != "inactive"),
                "boards": all_boards,
            }
            await write_adapter.put_bytes(
                "boards_seed.json",
                json.dumps(seed_out, ensure_ascii=False, indent=2).encode("utf-8"),
                content_type="application/json",
            )

    elapsed = time.monotonic() - t_start
    print(
        f"SNAPSHOT DONE ({'SMOKE' if is_smoke else 'FULL'}) in {elapsed:.1f}s: "
        f"boards={succeeded_boards}/{total_active_boards} ({success_rate*100:.2f}%), "
        f"jobs={total_jobs}, new={new_jobs_count}, pii={pii_hits}, "
        f"gz_mb={size_bytes / (1024*1024):.2f}, sha256={sha256_hex[:12]}"
    )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Build daily ATS SQLite+FTS5 snapshot.")
    parser.add_argument("--data-dir", type=str, default=str(WORKER_DIR / "data"))
    parser.add_argument("--max-boards", type=int, default=None, help="Isolated smoke mode board cap.")
    parser.add_argument("--output-dir", type=str, default=None, help="Output directory for smoke mode.")
    parser.add_argument("--resume", action="store_true", help="Reserved compatibility flag.")
    args = parser.parse_args()
    return asyncio.run(run_snapshot(args))


if __name__ == "__main__":
    raise SystemExit(main())
