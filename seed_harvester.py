#!/usr/bin/env python3
"""Live AI/SaaS/Tech ATS seed harvester (Phase 1).

Sources:
1. Curated AI/SaaS leaders (~50 boards, tier=1, source="leader")
2. SimplifyJobs public JSON feeds (New-Grad + Summer2026-Internships, tier=3, source="simplify")
3. YC OSS active AI/SaaS/B2B directory (cross-promotion to tier=2 + stage-2 GH/Ashby probing)

Standalone worker: imports ONLY from local `ats_core` (never `shared.ats_core`).
"""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import re
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx

WORKER_DIR = Path(__file__).resolve().parent
if str(WORKER_DIR) not in sys.path:
    sys.path.insert(0, str(WORKER_DIR))

from ats_core.ats_clients import ATSClient, ATSClientError, ResponseTooLargeError, validate_slug  # noqa: E402
from ats_core.normalizer import normalize_utc_iso  # noqa: E402

SIMPLIFY_URLS: tuple[str, ...] = (
    "https://raw.githubusercontent.com/SimplifyJobs/New-Grad-Positions/dev/.github/scripts/listings.json",
    "https://raw.githubusercontent.com/SimplifyJobs/Summer2026-Internships/dev/.github/scripts/listings.json",
)
YC_OSS_URL = "https://yc-oss.github.io/api/companies/all.json"

# Curated AI/SaaS/Tech leaders (tier=1, source="leader")
CURATED_LEADERS: tuple[tuple[str, str, str, str], ...] = (
    # (ats, api_slug, company_name, region)
    ("ashby", "openai", "OpenAI", "us"),
    ("greenhouse", "anthropic", "Anthropic", "us"),
    ("ashby", "perplexity", "Perplexity", "us"),
    ("ashby", "cursor", "Cursor", "us"),
    ("ashby", "linear", "Linear", "us"),
    ("greenhouse", "vercel", "Vercel", "us"),
    ("ashby", "ramp", "Ramp", "us"),
    ("greenhouse", "databricks", "Databricks", "us"),
    ("ashby", "cohere", "Cohere", "us"),
    ("greenhouse", "scaleai", "Scale AI", "us"),
    ("greenhouse", "runwayml", "Runway", "us"),
    ("ashby", "elevenlabs", "ElevenLabs", "us"),
    ("ashby", "harvey", "Harvey", "us"),
    ("greenhouse", "figma", "Figma", "us"),
    ("greenhouse", "notion", "Notion", "us"),
    ("ashby", "notion", "Notion", "us"),
    ("greenhouse", "stripe", "Stripe", "us"),
    ("greenhouse", "retool", "Retool", "us"),
    ("ashby", "supabase", "Supabase", "us"),
    ("ashby", "posthog", "PostHog", "us"),
    ("greenhouse", "cloudflare", "Cloudflare", "us"),
    ("greenhouse", "discord", "Discord", "us"),
    ("greenhouse", "coinbase", "Coinbase", "us"),
    ("greenhouse", "airtable", "Airtable", "us"),
    ("greenhouse", "brex", "Brex", "us"),
    ("greenhouse", "gusto", "Gusto", "us"),
    ("ashby", "vanta", "Vanta", "us"),
    ("ashby", "watershed", "Watershed", "us"),
    ("ashby", "modal", "Modal", "us"),
    ("ashby", "langchain", "LangChain", "us"),
    ("greenhouse", "togetherai", "Together AI", "us"),
    ("ashby", "replit", "Replit", "us"),
    ("ashby", "claylabs", "Clay", "us"),
    ("ashby", "hex", "Hex", "us"),
    ("greenhouse", "gleanwork", "Glean", "us"),
    ("ashby", "deel", "Deel", "us"),
    ("greenhouse", "mercury", "Mercury", "us"),
    ("greenhouse", "rippling", "Rippling", "us"),
    ("greenhouse", "benchling", "Benchling", "us"),
    ("greenhouse", "checkr", "Checkr", "us"),
    ("greenhouse", "samsara", "Samsara", "us"),
    ("greenhouse", "verkada", "Verkada", "us"),
    ("greenhouse", "andurilindustries", "Anduril", "us"),
    ("greenhouse", "gitlab", "GitLab", "us"),
    ("greenhouse", "elastic", "Elastic", "us"),
    ("greenhouse", "datadog", "Datadog", "us"),
    ("greenhouse", "dropbox", "Dropbox", "us"),
    ("greenhouse", "pinterest", "Pinterest", "us"),
    ("greenhouse", "twilio", "Twilio", "us"),
    ("greenhouse", "okta", "Okta", "us"),
    ("lever", "palantir", "Palantir", "us"),
    ("lever", "veeva", "Veeva", "us"),
    ("lever", "spotify", "Spotify", "us"),
    ("lever", "mistral", "Mistral AI", "eu"),
    ("ashby", "mistral", "Mistral AI", "us"),
    ("greenhouse", "huggingface", "Hugging Face", "us"),
    ("ashby", "writer", "Writer", "us"),
    ("ashby", "sierra", "Sierra", "us"),
)

# ATS URL extraction regexes
GH_URL_RE = re.compile(
    r"https?://(?:boards|job-boards)(?:\.eu)?\.greenhouse\.io/(?:embed/job_board\?for=)?([A-Za-z0-9._-]+)",
    re.IGNORECASE,
)
ASHBY_URL_RE = re.compile(
    r"https?://jobs\.ashbyhq\.com/([A-Za-z0-9._-]+)",
    re.IGNORECASE,
)
LEVER_URL_RE = re.compile(
    r"https?://jobs\.(eu\.)?lever\.co/([A-Za-z0-9._-]+)",
    re.IGNORECASE,
)

UUID_PREFIX_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-", re.IGNORECASE)
RANDOM_HASH_RE = re.compile(r"^[a-z0-9]{28,}$", re.IGNORECASE)
RESERVED_SLUGS = frozenset({"embed", "jobs", "api", "b", "meeting", "v0", "boards", "postings", "apply", "careers"})
NON_TECH_KEYWORDS = (
    "university",
    "college",
    "hospital",
    "school",
    "county",
    "city-of",
    "bank-of",
    "airlines",
    "hotel",
    "retail",
)

TECH_ROLE_KEYWORDS_RE = re.compile(
    r"\b(?:engineer|developer|software|ai|ml|machine\s+learning|data|scientist|product|"
    r"devops|sre|security|architect|research|backend|frontend|fullstack|full-stack|"
    r"cloud|platform|infra|infrastructure|analytics|llm|nlp|designer)\b",
    re.IGNORECASE,
)

YC_TECH_TERMS = (
    "ai",
    "artificial intelligence",
    "saas",
    "b2b",
    "developer",
    "fintech",
    "cloud",
    "security",
    "data",
    "analytics",
    "infrastructure",
    "software",
    "machine learning",
    "engineering",
    "devtools",
    "cybersecurity",
    "enterprise",
)

GENERIC_DOMAIN_STEMS = frozenset(
    {
        "github",
        "gitlab",
        "linkedin",
        "twitter",
        "x",
        "notion",
        "google",
        "apple",
        "facebook",
        "instagram",
        "youtube",
        "medium",
        "substack",
        "bit",
        "linktr",
        "cal",
        "calendly",
        "figma",
        "airtable",
        "webflow",
        "framer",
        "shopify",
        "stripe",
        "vercel",
        "netlify",
    }
)


def atomic_write_json(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f"{path.name}.{os.getpid()}.tmp")
    tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    os.replace(tmp, path)


def _domain_stem(url: str | None) -> str:
    if not url or not isinstance(url, str):
        return ""
    raw = url.strip()
    if not raw:
        return ""
    if "://" not in raw:
        raw = "https://" + raw
    try:
        host = (urlparse(raw).hostname or "").lower()
    except ValueError:
        return ""
    if host.startswith("www."):
        host = host[4:]
    if not host or "." not in host:
        return ""
    stem = host.split(".")[0]
    if len(stem) < 3 or stem in GENERIC_DOMAIN_STEMS:
        return ""
    if not re.fullmatch(r"[a-z0-9-]+", stem):
        return ""
    return stem


def _is_noisy_slug(raw_slug: str, company_name: str = "") -> bool:
    low = raw_slug.lower()
    if low in RESERVED_SLUGS:
        return True
    if UUID_PREFIX_RE.match(raw_slug):
        return True
    if RANDOM_HASH_RE.match(raw_slug) and re.search(r"\d", raw_slug) and re.search(r"[a-z]", raw_slug):
        return True
    haystack = f"{low} {company_name.lower()}"
    if any(kw in haystack for kw in NON_TECH_KEYWORDS):
        return True
    try:
        validate_slug(raw_slug)
    except ValueError:
        return True
    return False


def _is_yc_tech_company(comp: dict[str, Any]) -> bool:
    if str(comp.get("status") or "").strip() != "Active":
        return False
    parts: list[str] = []
    for k in ("industry", "subindustry", "one_liner"):
        val = comp.get(k)
        if isinstance(val, str):
            parts.append(val.lower())
    for k in ("industries", "tags"):
        val = comp.get(k)
        if isinstance(val, list):
            parts.extend(str(x).lower() for x in val)
    blob = " ".join(parts)
    return any(term in blob for term in YC_TECH_TERMS)


async def fetch_external_feeds() -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    yc_companies: list[dict[str, Any]] = []
    simplify_listings: list[dict[str, Any]] = []
    headers = {"User-Agent": "ATSCareerJobsAPI-SeedHarvester/0.1 (+whitehat-public-ats)"}
    async with httpx.AsyncClient(timeout=httpx.Timeout(30.0), follow_redirects=True, headers=headers) as client:
        yc_resp = await client.get(YC_OSS_URL)
        yc_resp.raise_for_status()
        yc_data = yc_resp.json()
        if isinstance(yc_data, list):
            yc_companies = [c for c in yc_data if isinstance(c, dict)]

        for url in SIMPLIFY_URLS:
            resp = await client.get(url)
            resp.raise_for_status()
            data = resp.json()
            if isinstance(data, list):
                simplify_listings.extend(x for x in data if isinstance(x, dict))
    return yc_companies, simplify_listings


def build_yc_index(yc_companies: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], dict[str, dict[str, Any]]]:
    tech_yc = [c for c in yc_companies if _is_yc_tech_company(c)]
    lookup: dict[str, dict[str, Any]] = {}
    for comp in tech_yc:
        slug = str(comp.get("slug") or "").strip().lower()
        name = str(comp.get("name") or "").strip()
        website = str(comp.get("website") or "").strip()
        stem = _domain_stem(website)
        keys = set()
        if slug:
            keys.add(slug)
            keys.add(slug.replace("-", ""))
        if stem:
            keys.add(stem)
            keys.add(stem.replace("-", ""))
        if name:
            compact_name = re.sub(r"[^a-z0-9]", "", name.lower())
            if len(compact_name) >= 4:
                keys.add(compact_name)
        for k in keys:
            existing = lookup.get(k)
            if existing is None or int(comp.get("team_size") or 0) > int(existing.get("team_size") or 0):
                lookup[k] = comp
    return tech_yc, lookup


def _merge_candidate(candidates: dict[tuple[str, str], dict[str, Any]], incoming: dict[str, Any]) -> None:
    key = (incoming["ats"], incoming["company_slug"])
    existing = candidates.get(key)
    if existing is None:
        candidates[key] = incoming
        return
    # Lower tier wins (1 < 2 < 3)
    if incoming["tier"] < existing["tier"]:
        existing["tier"] = incoming["tier"]
        existing["source"] = incoming["source"]
        # Preserve raw api_slug from higher-priority source if Lever
        if incoming["ats"] == "lever":
            existing["api_slug"] = incoming["api_slug"]
    # Enrich non-empty metadata
    for field in ("company_name", "yc_batch", "website"):
        if not existing.get(field) and incoming.get(field):
            existing[field] = incoming[field]
    if not existing.get("industries") and incoming.get("industries"):
        existing["industries"] = list(incoming["industries"])
    if incoming["ats"] == "lever" and incoming["region"] == "eu":
        existing["region"] = "eu"


def _extract_simplify_candidates(listings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    extracted: list[dict[str, Any]] = []
    for item in listings:
        comp_name = str(item.get("company_name") or "").strip()
        urls = []
        for field in ("url", "company_url"):
            val = item.get(field)
            if isinstance(val, str) and val.strip():
                urls.append(val.strip())
        for u in urls:
            m_gh = GH_URL_RE.search(u)
            if m_gh:
                raw_slug = m_gh.group(1).strip()
                if not _is_noisy_slug(raw_slug, comp_name):
                    extracted.append(
                        {
                            "ats": "greenhouse",
                            "company_slug": raw_slug.lower(),
                            "api_slug": raw_slug.lower(),
                            "company_name": comp_name or raw_slug.lower(),
                            "region": "us",
                            "source": "simplify",
                            "tier": 3,
                            "yc_batch": "",
                            "industries": [],
                            "website": "",
                        }
                    )
                continue
            m_ash = ASHBY_URL_RE.search(u)
            if m_ash:
                raw_slug = m_ash.group(1).strip()
                if not _is_noisy_slug(raw_slug, comp_name):
                    extracted.append(
                        {
                            "ats": "ashby",
                            "company_slug": raw_slug.lower(),
                            "api_slug": raw_slug.lower(),
                            "company_name": comp_name or raw_slug.lower(),
                            "region": "us",
                            "source": "simplify",
                            "tier": 3,
                            "yc_batch": "",
                            "industries": [],
                            "website": "",
                        }
                    )
                continue
            m_lv = LEVER_URL_RE.search(u)
            if m_lv:
                region = "eu" if m_lv.group(1) else "us"
                raw_slug = m_lv.group(2).strip()
                if not _is_noisy_slug(raw_slug, comp_name):
                    extracted.append(
                        {
                            "ats": "lever",
                            "company_slug": raw_slug.lower(),
                            "api_slug": raw_slug,  # Preserve exact case for Lever!
                            "company_name": comp_name or raw_slug,
                            "region": region,
                            "source": "simplify",
                            "tier": 3,
                            "yc_batch": "",
                            "industries": [],
                            "website": "",
                        }
                    )
    return extracted


def _match_yc(cand: dict[str, Any], yc_lookup: dict[str, dict[str, Any]]) -> dict[str, Any] | None:
    slug = cand["company_slug"]
    for key in (slug, slug.replace("-", ""), slug.replace("_", ""), slug.replace(".", "")):
        if key in yc_lookup:
            return yc_lookup[key]
    comp_name = cand.get("company_name") or ""
    if comp_name:
        compact = re.sub(r"[^a-z0-9]", "", comp_name.lower())
        if len(compact) >= 4 and compact in yc_lookup:
            return yc_lookup[compact]
    return None


def _tech_ratio(ats: str, payload: Any) -> tuple[int, float]:
    if ats in ("greenhouse", "ashby"):
        jobs = payload.get("jobs") if isinstance(payload, dict) else None
        if not isinstance(jobs, list):
            return 0, 0.0
        titles = [str(j.get("title") or "") for j in jobs if isinstance(j, dict)]
    else:
        if not isinstance(payload, list):
            return 0, 0.0
        titles = [str(j.get("text") or "") for j in payload if isinstance(j, dict)]
    total = len(titles)
    if total == 0:
        return 0, 0.0
    hits = sum(1 for t in titles if TECH_ROLE_KEYWORDS_RE.search(t))
    return total, hits / float(total)


def _load_checkpoint(ckpt_path: Path) -> dict[str, dict[str, Any]]:
    if not ckpt_path.exists():
        return {}
    try:
        data = json.loads(ckpt_path.read_text(encoding="utf-8"))
        if isinstance(data, dict) and isinstance(data.get("results"), dict):
            return data["results"]
    except (ValueError, OSError):
        pass
    return {}


def _save_checkpoint(ckpt_path: Path, results: dict[str, dict[str, Any]]) -> None:
    atomic_write_json(
        ckpt_path,
        {
            "updated_at": normalize_utc_iso(datetime.now(timezone.utc)),
            "count": len(results),
            "results": results,
        },
    )


def _make_board_entry(cand: dict[str, Any], active_jobs: int, verified_at: str) -> dict[str, Any]:
    return {
        "ats": cand["ats"],
        "company_slug": cand["company_slug"],
        "api_slug": cand["api_slug"],
        "company_name": cand.get("company_name") or cand["company_slug"],
        "region": cand["region"],
        "source": cand["source"],
        "tier": int(cand["tier"]),
        "status": "active",
        "consecutive_404": 0,
        "active_jobs": int(active_jobs),
        "yc_batch": str(cand.get("yc_batch") or ""),
        "industries": list(cand.get("industries") or []),
        "website": str(cand.get("website") or ""),
        "last_verified_at": verified_at,
    }


async def probe_candidates(
    client: ATSClient,
    items: list[dict[str, Any]],
    results: dict[str, dict[str, Any]],
    ckpt_path: Path,
    *,
    label: str,
    concurrency: int = 28,
) -> tuple[int, int]:
    """Probe candidates with checkpointing every 100 boards. Returns (probed_new, passed_new)."""
    sem = asyncio.Semaphore(concurrency)
    pending = [c for c in items if f"{c['ats']}:{c['company_slug']}" not in results]
    total = len(pending)
    if total == 0:
        print(f"[{label}] 0 new candidates to probe (all checkpointed).")
        return 0, 0

    print(f"[{label}] Probing {total} candidates (concurrency={concurrency})...")
    done = 0
    passed_new = 0
    t0 = time.monotonic()

    async def _one(cand: dict[str, Any]) -> None:
        nonlocal done, passed_new
        key = f"{cand['ats']}:{cand['company_slug']}"
        async with sem:
            try:
                status, payload = await client.fetch_board(
                    cand["ats"],
                    cand["api_slug"],
                    region=cand["region"],
                    include_content=False,
                    include_compensation=False,
                )
            except (ATSClientError, ResponseTooLargeError, ValueError, Exception) as exc:
                results[key] = {"ok": False, "status": 0, "error": str(exc)[:160]}
                done += 1
                return

            if status != 200 or payload is None:
                results[key] = {"ok": False, "status": int(status), "active_jobs": 0}
                done += 1
                return

            active_jobs, tech_ratio = _tech_ratio(cand["ats"], payload)
            del payload
            tech_pass = (cand["tier"] in (1, 2)) or (tech_ratio >= 0.25)
            ok = (active_jobs >= 1) and tech_pass
            verified_at = normalize_utc_iso(datetime.now(timezone.utc))
            rec = {
                "ok": ok,
                "status": 200,
                "active_jobs": active_jobs,
                "tech_ratio": round(tech_ratio, 4),
                "verified_at": verified_at,
                "board": _make_board_entry(cand, active_jobs, verified_at) if ok else None,
            }
            results[key] = rec
            if ok:
                passed_new += 1
            done += 1
            if done % 100 == 0 or done == total:
                _save_checkpoint(ckpt_path, results)
                elapsed = time.monotonic() - t0
                print(
                    f"  [{label}] {done}/{total} done | passed_new={passed_new} | "
                    f"elapsed={elapsed:.1f}s"
                )

    tasks = [asyncio.create_task(_one(c)) for c in pending]
    await asyncio.gather(*tasks)
    _save_checkpoint(ckpt_path, results)
    return done, passed_new


def _yc_probe_slugs(comp: dict[str, Any]) -> list[str]:
    slugs: list[str] = []
    raw_slug = str(comp.get("slug") or "").strip().lower()
    if raw_slug and not _is_noisy_slug(raw_slug, str(comp.get("name") or "")):
        slugs.append(raw_slug)
        compact = raw_slug.replace("-", "")
        if compact != raw_slug and not _is_noisy_slug(compact, str(comp.get("name") or "")):
            slugs.append(compact)
    stem = _domain_stem(comp.get("website"))
    if stem and stem not in slugs and not _is_noisy_slug(stem, str(comp.get("name") or "")):
        slugs.append(stem)
    return slugs[:2]


async def run_harvest(args: argparse.Namespace) -> int:
    data_dir = Path(args.data_dir)
    data_dir.mkdir(parents=True, exist_ok=True)
    ckpt_path = data_dir / "seed_checkpoint.json"
    seed_out_path = data_dir / "boards_seed.json"
    stats_out_path = data_dir / "seed_stats.json"

    t_start = time.monotonic()
    print("Fetching YC OSS and SimplifyJobs feeds...")
    yc_raw, simplify_raw = await fetch_external_feeds()
    tech_yc, yc_lookup = build_yc_index(yc_raw)
    print(f"Loaded YC OSS={len(yc_raw)} (tech active={len(tech_yc)}), SimplifyJobs={len(simplify_raw)}")

    # Build deduplicated Stage 1 candidates (Source A Leaders + Source B SimplifyJobs)
    candidates: dict[tuple[str, str], dict[str, Any]] = {}
    for ats, raw_slug, name, region in CURATED_LEADERS:
        if _is_noisy_slug(raw_slug, name):
            continue
        _merge_candidate(
            candidates,
            {
                "ats": ats,
                "company_slug": raw_slug.lower(),
                "api_slug": raw_slug if ats == "lever" else raw_slug.lower(),
                "company_name": name,
                "region": region if ats == "lever" else "us",
                "source": "leader",
                "tier": 1,
                "yc_batch": "",
                "industries": [],
                "website": "",
            },
        )

    simplify_extracted = _extract_simplify_candidates(simplify_raw)
    for item in simplify_extracted:
        _merge_candidate(candidates, item)

    # Pre-probing YC cross-match promotion (prevents tier inversion before skip/filter/cap!)
    matched_yc_ids: set[int] = set()
    yc_promoted = 0
    for cand in candidates.values():
        yc_comp = _match_yc(cand, yc_lookup)
        if yc_comp is not None:
            yc_id = yc_comp.get("id")
            if isinstance(yc_id, int):
                matched_yc_ids.add(yc_id)
            if cand["tier"] > 2:
                cand["tier"] = 2
                cand["source"] = "yc"
                yc_promoted += 1
            if not cand["yc_batch"]:
                cand["yc_batch"] = str(yc_comp.get("batch") or "")
            if not cand["industries"]:
                inds = yc_comp.get("industries") or []
                cand["industries"] = [str(x) for x in inds if str(x).strip()] if isinstance(inds, list) else []
            if not cand["website"]:
                cand["website"] = str(yc_comp.get("website") or "")
            if yc_comp.get("name") and cand["company_name"] == cand["company_slug"]:
                cand["company_name"] = str(yc_comp["name"])

    stage1_list = sorted(candidates.values(), key=lambda c: (c["tier"], c["ats"], c["company_slug"]))
    print(
        f"Stage 1 unique candidates={len(stage1_list)} "
        f"(GH={sum(1 for c in stage1_list if c['ats']=='greenhouse')}, "
        f"Ashby={sum(1 for c in stage1_list if c['ats']=='ashby')}, "
        f"Lever={sum(1 for c in stage1_list if c['ats']=='lever')}, "
        f"YC cross-promoted={yc_promoted})"
    )

    results = _load_checkpoint(ckpt_path) if args.resume else {}
    if results:
        print(f"Resumed checkpoint with {len(results)} cached probe entries.")

    async with ATSClient(profile="worker") as client:
        # Stage 1: Probe Leaders + SimplifyJobs (GH & Ashby first, Lever in parallel gated by 1s host lock)
        await probe_candidates(client, stage1_list, results, ckpt_path, label="Stage1", concurrency=28)

        # Count Stage 1 passed boards
        passed_map: dict[tuple[str, str], dict[str, Any]] = {}
        for k, rec in results.items():
            if rec.get("ok") and isinstance(rec.get("board"), dict):
                b = rec["board"]
                passed_map[(b["ats"], b["company_slug"])] = b
        print(f"Stage 1 passed active boards: {len(passed_map)}")

        # Stage 2: Unmatched YC OSS Active (GH + Ashby only, sorted by isHiring DESC, team_size DESC)
        unmatched_yc = [
            c for c in tech_yc if not (isinstance(c.get("id"), int) and c["id"] in matched_yc_ids)
        ]
        unmatched_yc.sort(
            key=lambda c: (
                1 if c.get("isHiring") else 0,
                int(c.get("team_size") or 0),
                str(c.get("slug") or ""),
            ),
            reverse=True,
        )

        yc_candidates_gh_ashby: list[dict[str, Any]] = []
        seen_yc_keys: set[tuple[str, str]] = set(candidates.keys())
        for comp in unmatched_yc[: args.yc_probe_limit]:
            slugs = _yc_probe_slugs(comp)
            inds = comp.get("industries") or []
            ind_list = [str(x) for x in inds if str(x).strip()] if isinstance(inds, list) else []
            for slug in slugs:
                for ats in ("greenhouse", "ashby"):
                    key = (ats, slug)
                    if key in seen_yc_keys:
                        continue
                    seen_yc_keys.add(key)
                    yc_candidates_gh_ashby.append(
                        {
                            "ats": ats,
                            "company_slug": slug,
                            "api_slug": slug,
                            "company_name": str(comp.get("name") or slug),
                            "region": "us",
                            "source": "yc",
                            "tier": 2,
                            "yc_batch": str(comp.get("batch") or ""),
                            "industries": ind_list,
                            "website": str(comp.get("website") or ""),
                        }
                    )

        # Probe YC in chunks of 300 until comfortable pool >= target_max or exhausted
        chunk_size = 300
        for idx in range(0, len(yc_candidates_gh_ashby), chunk_size):
            if len(passed_map) >= args.target_max + 200:
                print(f"Reached ample active pool ({len(passed_map)}); stopping YC GH/Ashby probing early.")
                break
            chunk = yc_candidates_gh_ashby[idx : idx + chunk_size]
            await probe_candidates(
                client,
                chunk,
                results,
                ckpt_path,
                label=f"Stage2-YC[{idx}:{idx+len(chunk)}]",
                concurrency=24,
            )
            passed_map.clear()
            for rec in results.values():
                if rec.get("ok") and isinstance(rec.get("board"), dict):
                    b = rec["board"]
                    passed_map[(b["ats"], b["company_slug"])] = b
            print(f"Cumulative passed active boards: {len(passed_map)}")

        # Optional Stage 2 Lever fallback ONLY if still < target_min (team_size >= 50, max 200 companies)
        if len(passed_map) < args.target_min:
            lever_yc_targets = [
                c for c in unmatched_yc if int(c.get("team_size") or 0) >= 50
            ][: args.lever_yc_limit]
            lever_cands: list[dict[str, Any]] = []
            for comp in lever_yc_targets:
                slugs = _yc_probe_slugs(comp)[:1]
                inds = comp.get("industries") or []
                ind_list = [str(x) for x in inds if str(x).strip()] if isinstance(inds, list) else []
                for slug in slugs:
                    key = ("lever", slug)
                    if key in seen_yc_keys:
                        continue
                    seen_yc_keys.add(key)
                    lever_cands.append(
                        {
                            "ats": "lever",
                            "company_slug": slug,
                            "api_slug": slug,
                            "company_name": str(comp.get("name") or slug),
                            "region": "us",
                            "source": "yc",
                            "tier": 2,
                            "yc_batch": str(comp.get("batch") or ""),
                            "industries": ind_list,
                            "website": str(comp.get("website") or ""),
                        }
                    )
            await probe_candidates(client, lever_cands, results, ckpt_path, label="Stage2-YC-Lever", concurrency=4)
            passed_map.clear()
            for rec in results.values():
                if rec.get("ok") and isinstance(rec.get("board"), dict):
                    b = rec["board"]
                    passed_map[(b["ats"], b["company_slug"])] = b

    # Deterministic sort & cap: (tier ASC, -active_jobs, company_slug ASC)
    all_passed = list(passed_map.values())
    all_passed.sort(key=lambda b: (int(b["tier"]), -int(b["active_jobs"]), b["company_slug"]))
    final_boards = all_passed[: args.target_max]

    generated_at = normalize_utc_iso(datetime.now(timezone.utc))
    seed_payload = {
        "generated_at": generated_at,
        "total_active": len(final_boards),
        "boards": final_boards,
    }
    atomic_write_json(seed_out_path, seed_payload)

    elapsed = time.monotonic() - t_start
    by_ats = {a: sum(1 for b in final_boards if b["ats"] == a) for a in ("greenhouse", "ashby", "lever")}
    by_tier = {str(t): sum(1 for b in final_boards if int(b["tier"]) == t) for t in (1, 2, 3)}
    by_source = {s: sum(1 for b in final_boards if b["source"] == s) for s in ("leader", "yc", "simplify")}
    total_jobs_advertised = sum(int(b["active_jobs"]) for b in final_boards)
    stats = {
        "generated_at": generated_at,
        "elapsed_seconds": round(elapsed, 2),
        "total_probed_cached": len(results),
        "total_passed_before_cap": len(all_passed),
        "total_active": len(final_boards),
        "total_jobs_advertised": total_jobs_advertised,
        "by_ats": by_ats,
        "by_tier": by_tier,
        "by_source": by_source,
        "yc_cross_promoted": yc_promoted,
    }
    atomic_write_json(stats_out_path, stats)

    print(
        f"SEED DONE in {elapsed:.1f}s: total_active={len(final_boards)} "
        f"(before_cap={len(all_passed)}), by_ats={by_ats}, by_tier={by_tier}, "
        f"advertised_jobs={total_jobs_advertised}"
    )
    if len(final_boards) < args.target_min:
        print(f"ERROR: total_active={len(final_boards)} < target_min={args.target_min}", file=sys.stderr)
        return 1
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Harvest active AI/SaaS ATS boards into boards_seed.json.")
    parser.add_argument("--target-min", type=int, default=1000)
    parser.add_argument("--target-max", type=int, default=2000)
    parser.add_argument("--yc-probe-limit", type=int, default=600)
    parser.add_argument("--lever-yc-limit", type=int, default=200)
    parser.add_argument("--data-dir", type=str, default=str(WORKER_DIR / "data"))
    parser.add_argument("--resume", action="store_true")
    args = parser.parse_args()
    return asyncio.run(run_harvest(args))


if __name__ == "__main__":
    raise SystemExit(main())
