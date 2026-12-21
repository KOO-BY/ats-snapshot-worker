"""Normalization, salary extraction, UTC ISO formatting, and 2-layer PII redaction.

Defines the strict 25-column NormalizedJob SSOT shared by Worker and Actor.
Internal modules in shared/ats_core MUST use relative imports only.
"""
from __future__ import annotations

import html
import re
from datetime import datetime, timezone
from typing import Any, Iterable, Mapping
from urllib.parse import urlsplit

JOB_COLUMNS: tuple[str, ...] = (
    # Identity & core (9)
    "job_uid",
    "ats",
    "region",
    "company_slug",
    "company_name",
    "company_tags",
    "job_id",
    "title",
    "job_url",
    # Workplace & org (7)
    "location",
    "country_code",
    "department",
    "workplace_type",
    "is_remote",
    "employment_type",
    "seniority",
    # Compensation, tags & timestamps (9)
    "salary_min",
    "salary_max",
    "salary_currency",
    "salary_period",
    "salary_raw",
    "tech_tags",
    "summary_snippet",
    "published_at",
    "first_seen_at",
)

TEXT_REDACTION_FIELDS: tuple[str, ...] = (
    "company_name",
    "company_tags",
    "title",
    "job_url",
    "location",
    "department",
    "salary_raw",
    "summary_snippet",
    "description_text",
)

CORPORATE_EMAIL_PREFIXES: tuple[str, ...] = (
    "careers@",
    "jobs@",
    "recruiting@",
    "talent@",
    "hr@",
    "info@",
    "hello@",
    "support@",
    "press@",
    "legal@",
    "privacy@",
    "security@",
    "noreply@",
    "contact@",
    "admin@",
    "sales@",
)

EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")

# Matches explicit phone formats while avoiding UUIDs, hex hashes, and YYYY-MM-DD dates.
PHONE_RE = re.compile(
    r"(?<![A-Za-z0-9-])"
    r"(?:"
    r"\+\d{1,3}[\s.-]?\(?\d{2,4}\)?[\s.-]?\d{3,4}[\s.-]?\d{3,4}"
    r"|1[\s.-]\(?\d{3}\)?[\s.-]\d{3}[\s.-]\d{4}"
    r"|\(\d{3}\)[\s.-]?\d{3}[\s.-]\d{4}"
    r"|\d{3}[\s.-]\d{3}[\s.-]\d{4}"
    r")"
    r"(?![A-Za-z0-9-])"
)

_BLOCK_TAG_RE = re.compile(r"</?(?:p|div|br|li|ul|ol|h[1-6]|tr|td|th|section|article|blockquote)\b[^>]*>", re.I)
_HTML_TAG_RE = re.compile(r"<[^>]+>")
_MULTI_WS_RE = re.compile(r"\s+")

# USD yearly salary range extraction (supports 6- and 7-digit amounts up to $1,500,000)
USD_SALARY_RANGE_RE = re.compile(
    r"(?<![A-Za-z])(?:US)?\$\s*([0-9]{1,3}(?:,[0-9]{3})+|[0-9]{5,7})(?:\.\d{2})?"
    r"\s*(?:-|–|—|\bto\b|\bthrough\b)\s*"
    r"(?<![A-Za-z])(?:US)?\$\s*([0-9]{1,3}(?:,[0-9]{3})+|[0-9]{5,7})(?:\.\d{2})?",
    re.IGNORECASE,
)

# Non-USD dollar prefix guard applied on slice text[max(0, m.start()-6):m.start()+1]
NON_USD_PREFIX_RE = re.compile(
    r"(?<![A-Za-z])(?:(?:CA|AU|NZ|SG|HK|MX)\s*|(?:CA|C|A|AU|NZ|S|SG|HK|MX))\$",
    re.IGNORECASE,
)
NON_USD_CODE_RE = re.compile(r"\b(?:CAD|AUD|NZD|SGD|HKD|MXN)\b", re.IGNORECASE)
_NON_YEARLY_CUE_RE = re.compile(r"\b(?:per\s+hour|/\s*hr|hourly|per\s+month|/\s*mo|monthly|per\s+week|weekly)\b", re.I)

_TECH_TAG_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("python", re.compile(r"\bpython\b", re.I)),
    ("typescript", re.compile(r"\btypescript\b", re.I)),
    ("javascript", re.compile(r"\bjavascript\b|\bnode\.?js\b", re.I)),
    ("go", re.compile(r"\bgolang\b|\bgo\s+developer\b|\bgo\s+engineer\b", re.I)),
    ("rust", re.compile(r"\brust\b", re.I)),
    ("java", re.compile(r"\bjava\b(?!script)", re.I)),
    ("c++", re.compile(r"\bc\+\+", re.I)),
    ("sql", re.compile(r"\bsql\b|\bpostgres(?:ql)?\b", re.I)),
    ("react", re.compile(r"\breact(?:\.js)?\b|\bnext\.?js\b", re.I)),
    ("kubernetes", re.compile(r"\bkubernetes\b|\bk8s\b", re.I)),
    ("aws", re.compile(r"\baws\b|\bamazon web services\b", re.I)),
    ("gcp", re.compile(r"\bgcp\b|\bgoogle cloud\b", re.I)),
    ("terraform", re.compile(r"\bterraform\b", re.I)),
    ("pytorch", re.compile(r"\bpytorch\b", re.I)),
    ("llm", re.compile(r"\bllm[s]?\b|\blarge language model[s]?\b|\brag\b", re.I)),
    ("ml", re.compile(r"\bmachine learning\b|\bml\b", re.I)),
    ("ai", re.compile(r"\bai\b|\bartificial intelligence\b", re.I)),
    ("nlp", re.compile(r"\bnlp\b|\bnatural language\b", re.I)),
    ("docker", re.compile(r"\bdocker\b", re.I)),
    ("kafka", re.compile(r"\bkafka\b", re.I)),
    ("spark", re.compile(r"\bspark\b|\bdatabricks\b", re.I)),
    ("snowflake", re.compile(r"\bsnowflake\b", re.I)),
)

_COUNTRY_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("GB", re.compile(r"\b(?:united kingdom|uk|london|manchester|edinburgh|cambridge,\s*uk|england)\b", re.I)),
    ("CA", re.compile(r"\b(?:canada|toronto|vancouver|montreal|ottawa|waterloo)\b|,\s*(?:ON|BC|QC|AB)\b")),
    ("DE", re.compile(r"\b(?:germany|berlin|munich|hamburg|frankfurt)\b", re.I)),
    ("FR", re.compile(r"\b(?:france|paris|lyon)\b", re.I)),
    ("IE", re.compile(r"\b(?:ireland|dublin)\b", re.I)),
    ("NL", re.compile(r"\b(?:netherlands|amsterdam)\b", re.I)),
    ("SG", re.compile(r"\bsingapore\b", re.I)),
    ("AU", re.compile(r"\b(?:australia|sydney|melbourne)\b", re.I)),
    ("IN", re.compile(r"\b(?:india|bengaluru|bangalore|mumbai|hyderabad|delhi)\b", re.I)),
    ("JP", re.compile(r"\b(?:japan|tokyo|osaka)\b", re.I)),
    ("KR", re.compile(r"\b(?:south korea|korea|seoul)\b", re.I)),
    (
        "US",
        re.compile(
            r"\b(?:united states|usa|u\.s\.|san francisco|new york|nyc|seattle|austin|boston|"
            r"los angeles|chicago|denver|miami|atlanta|washington,?\s*d\.?c\.?|palo alto|mountain view|"
            r"sunnyvale|menlo park|san jose|san mateo)\b"
            r"|,\s*(?:AL|AK|AZ|AR|CA|CO|CT|DE|FL|GA|HI|ID|IL|IN|IA|KS|KY|LA|ME|MD|MA|MI|MN|MS|"
            r"MO|MT|NE|NV|NH|NJ|NM|NY|NC|ND|OH|OK|OR|PA|RI|SC|SD|TN|TX|UT|VT|VA|WA|WV|WI|WY|DC)\b"
        ),
    ),
)


def normalize_utc_iso(value: Any, *, allow_empty: bool = False) -> str:
    """Normalize ISO 8601 strings, datetime objects, or epoch s/ms to strict UTC YYYY-MM-DDTHH:MM:SSZ."""
    if value is None or (isinstance(value, str) and not value.strip()):
        if allow_empty:
            return ""
        raise ValueError("Empty timestamp cannot be normalized to UTC ISO")

    if isinstance(value, bool):
        raise ValueError(f"Invalid boolean timestamp: {value!r}")

    if isinstance(value, (int, float)):
        ts = float(value)
        if abs(ts) > 1e11:
            ts /= 1000.0
        try:
            dt = datetime.fromtimestamp(ts, tz=timezone.utc)
        except (OSError, OverflowError, ValueError) as exc:
            raise ValueError(f"Invalid epoch timestamp: {value!r}") from exc
        return dt.strftime("%Y-%m-%dT%H:%M:%SZ")

    if isinstance(value, datetime):
        dt = value if value.tzinfo is not None else value.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    if isinstance(value, str):
        raw = value.strip()
        if raw.endswith(("Z", "z")):
            raw = raw[:-1] + "+00:00"
        # Handle YYYY-MM-DD date-only strings cleanly
        if re.fullmatch(r"\d{4}-\d{2}-\d{2}", raw):
            raw = f"{raw}T00:00:00+00:00"
        try:
            dt = datetime.fromisoformat(raw)
        except ValueError as exc:
            raise ValueError(f"Invalid ISO timestamp: {value!r}") from exc
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    raise ValueError(f"Unsupported timestamp type: {type(value).__name__}")


def strip_html_to_text(raw_html: str | None) -> str:
    """Convert (potentially double-escaped) HTML into clean plain text."""
    if not raw_html:
        return ""
    # Unescape first so Greenhouse's double-escaped '&lt;p&gt;' tags are stripped properly
    text = html.unescape(str(raw_html))
    text = _BLOCK_TAG_RE.sub(" ", text)
    text = _HTML_TAG_RE.sub(" ", text)
    text = html.unescape(text)
    text = _MULTI_WS_RE.sub(" ", text).strip()
    return text


def redact_pii(text: str | None) -> str:
    """Redact personal emails and explicit phone numbers while keeping corporate prefixes."""
    if not text:
        return ""

    def _replace_email(match: re.Match[str]) -> str:
        addr = match.group(0)
        if addr.lower().startswith(CORPORATE_EMAIL_PREFIXES):
            return addr
        return "[REDACTED]"

    out = EMAIL_RE.sub(_replace_email, str(text))
    out = PHONE_RE.sub("[REDACTED]", out)
    return out


def _sanitize_job_url(url: str | None) -> str:
    """Allow only http/https URLs with a non-empty netloc and redact embedded PII."""
    raw = str(url or "").strip()
    if not raw:
        return ""
    try:
        parsed = urlsplit(raw)
    except ValueError:
        return ""
    if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
        return ""
    return redact_pii(raw)


def redact_record(record: Mapping[str, Any]) -> dict[str, Any]:
    """Second-layer PII redaction across all text fields of a normalized record."""
    cleaned = dict(record)
    for field in TEXT_REDACTION_FIELDS:
        if field in cleaned and isinstance(cleaned[field], str):
            if field == "job_url":
                cleaned[field] = _sanitize_job_url(cleaned[field])
            else:
                cleaned[field] = redact_pii(cleaned[field])
    return cleaned


def find_pii_hits(records: Iterable[Mapping[str, Any]]) -> list[str]:
    """Return sample personal email / phone matches detected across records."""
    hits: list[str] = []
    for rec in records:
        for val in rec.values():
            if not isinstance(val, str) or not val:
                continue
            for em in EMAIL_RE.findall(val):
                if not em.lower().startswith(CORPORATE_EMAIL_PREFIXES):
                    hits.append(em)
            for ph in PHONE_RE.findall(val):
                hits.append(ph)
    return hits


def count_pii_hits(records: Iterable[Mapping[str, Any]]) -> int:
    """Count personal email and explicit phone hits across records (must be 0)."""
    return len(find_pii_hits(records))


def build_description_fields(
    raw_text: str | None,
    *,
    max_chars: int = 8000,
    force_truncated: bool = False,
    already_plain: bool = False,
) -> dict[str, Any]:
    """Build the optional 2-key extension for includeDescription=True."""
    source = str(raw_text or "") if already_plain else strip_html_to_text(raw_text)
    plain = redact_pii(source)
    truncated = force_truncated or (len(plain) > max_chars)
    if len(plain) > max_chars:
        plain = plain[:max_chars].rstrip()
    return {
        "description_text": plain,
        "description_truncated": bool(truncated),
    }


def _normalize_period(raw_period: str | None) -> str:
    if not raw_period:
        return "unspecified"
    low = str(raw_period).strip().lower()
    if any(k in low for k in ("year", "annual", "annum", "salary")):
        return "yearly"
    if "month" in low:
        return "monthly"
    if "hour" in low:
        return "hourly"
    return "unspecified"


def _safe_int_salary(val: Any) -> int | None:
    if val is None or isinstance(val, bool):
        return None
    try:
        num = float(str(val).replace(",", "").strip())
    except ValueError:
        return None
    if num <= 0:
        return None
    return int(round(num))


def extract_usd_yearly_salary_from_text(
    text: str | None,
) -> tuple[int | None, int | None, str, str, str]:
    """Extract USD yearly salary range from plain text while excluding non-USD dollars."""
    if not text:
        return None, None, "", "unspecified", ""

    for m in USD_SALARY_RANGE_RE.finditer(text):
        prefix_slice = text[max(0, m.start() - 6) : m.start() + 1]
        if NON_USD_PREFIX_RE.search(prefix_slice):
            continue
        around_slice = text[max(0, m.start() - 20) : m.end() + 20]
        if NON_USD_CODE_RE.search(around_slice):
            continue
        if _NON_YEARLY_CUE_RE.search(around_slice):
            continue

        s_min = int(m.group(1).replace(",", ""))
        s_max = int(m.group(2).replace(",", ""))
        if s_min > s_max:
            s_min, s_max = s_max, s_min
        if not (30_000 <= s_min <= s_max <= 1_500_000):
            continue
        raw_match = m.group(0).strip()
        return s_min, s_max, "USD", "yearly", raw_match

    return None, None, "", "unspecified", ""


def _extract_ashby_salary(job: Mapping[str, Any], plain_desc: str) -> tuple[int | None, int | None, str, str, str]:
    comp = job.get("compensation")
    if isinstance(comp, Mapping):
        summary_components = comp.get("summaryComponents") or []
        for item in summary_components:
            if not isinstance(item, Mapping):
                continue
            comp_type = str(item.get("compensationType") or "").lower()
            if comp_type and comp_type not in ("salary", "base_salary", "basesalary", "compensation"):
                continue
            s_min = _safe_int_salary(item.get("minValue"))
            s_max = _safe_int_salary(item.get("maxValue"))
            currency = str(item.get("currencyCode") or "").strip().upper()
            period = _normalize_period(item.get("interval"))
            raw = str(item.get("label") or comp.get("compensationTierSummary") or "").strip()
            if (s_min is not None or s_max is not None) and currency:
                return s_min, s_max, currency, period, raw

        tier_summary = comp.get("compensationTierSummary")
        if isinstance(tier_summary, str) and tier_summary.strip():
            extracted = extract_usd_yearly_salary_from_text(tier_summary)
            if extracted[0] is not None:
                return extracted

    return extract_usd_yearly_salary_from_text(plain_desc)


def _extract_lever_salary(job: Mapping[str, Any], plain_desc: str) -> tuple[int | None, int | None, str, str, str]:
    sr = job.get("salaryRange")
    if isinstance(sr, Mapping):
        s_min = _safe_int_salary(sr.get("min"))
        s_max = _safe_int_salary(sr.get("max"))
        currency = str(sr.get("currency") or "").strip().upper()
        period = _normalize_period(sr.get("interval"))
        if s_min is not None or s_max is not None:
            raw_parts = []
            if s_min is not None and s_max is not None:
                raw_parts.append(f"{currency} {s_min:,}-{s_max:,}".strip())
            elif s_min is not None:
                raw_parts.append(f"{currency} {s_min:,}".strip())
            else:
                raw_parts.append(f"{currency} {s_max:,}".strip())
            if period != "unspecified":
                raw_parts.append(period)
            return s_min, s_max, currency, period, " ".join(raw_parts).strip()

    return extract_usd_yearly_salary_from_text(plain_desc)


def _infer_workplace(raw_workplace: str | None, is_remote_flag: Any, location: str, title: str) -> tuple[str, int]:
    low = (raw_workplace or "").strip().lower()
    if low in ("remote", "fully_remote", "fully-remote"):
        return "remote", 1
    if low == "hybrid":
        return "hybrid", 0
    if low in ("onsite", "on-site", "on_site", "in-person", "in_person"):
        return "onsite", 0
    if is_remote_flag is True:
        return "remote", 1

    blob = f"{location} {title}".lower()
    if "remote" in blob and "hybrid" not in blob:
        return "remote", 1
    if "hybrid" in blob:
        return "hybrid", 0
    if any(k in blob for k in ("on-site", "onsite", "in-office")):
        return "onsite", 0
    return "unspecified", 0


def _infer_country_code(location: str, is_remote: int, raw_country: str | None = None) -> str:
    if raw_country and len(str(raw_country).strip()) == 2 and str(raw_country).strip().isalpha():
        return str(raw_country).strip().upper()
    loc = location or ""
    for code, pattern in _COUNTRY_RULES:
        if pattern.search(loc):
            return code
    if is_remote == 1 or "remote" in loc.lower():
        return "REMOTE"
    return ""


def _infer_employment_type(raw_val: str | None, title: str) -> str:
    blob = f"{raw_val or ''} {title}".lower()
    if any(k in blob for k in ("intern", "internship", "co-op")):
        return "intern"
    if any(k in blob for k in ("part-time", "part_time", "part time", "parttime")):
        return "part_time"
    if any(k in blob for k in ("contract", "contractor", "freelance", "temp")):
        return "contract"
    if any(k in blob for k in ("full-time", "full_time", "full time", "fulltime")):
        return "full_time"
    return "unspecified"


def _infer_seniority(title: str) -> str:
    t = title or ""
    if re.search(r"\b(?:intern|internship|co-op)\b", t, re.I):
        return "intern"
    if re.search(r"\b(?:vp|vice president|chief|cto|ceo|cfo|coo|head of|svp|evp)\b", t, re.I):
        return "exec"
    if re.search(r"\bdirector\b", t, re.I):
        return "director"
    if re.search(r"\b(?:staff|principal|distinguished|fellow)\b", t, re.I):
        return "staff"
    if re.search(r"\b(?:lead|engineering manager|manager|tech lead)\b", t, re.I):
        return "lead"
    if re.search(r"\b(?:senior|sr\.?|iii|iv)\b", t, re.I):
        return "senior"
    if re.search(r"\b(?:junior|jr\.?|entry|new grad|graduate|associate|level i)\b", t, re.I):
        return "entry"
    if re.search(r"\b(?:engineer|developer|scientist|designer|analyst|product manager)\b", t, re.I):
        return "mid"
    return "unspecified"


def _extract_tech_tags(title: str, plain_desc: str, *, max_tags: int = 8) -> str:
    blob = f"{title} {plain_desc[:4000]}"
    tags: list[str] = []
    for tag, pattern in _TECH_TAG_PATTERNS:
        if pattern.search(blob):
            tags.append(tag)
            if len(tags) >= max_tags:
                break
    return ",".join(tags)


def _make_summary_snippet(plain_desc: str, max_chars: int = 300) -> str:
    if not plain_desc:
        return ""
    snippet = redact_pii(plain_desc)
    if len(snippet) > max_chars:
        return snippet[:max_chars].rstrip()
    return snippet


def _format_tags(company_tags: Iterable[str] | str | None) -> str:
    if not company_tags:
        return ""
    if isinstance(company_tags, str):
        return company_tags.strip()
    return ",".join(str(t).strip() for t in company_tags if str(t).strip())


def _safe_utc_or_empty(value: Any) -> str:
    try:
        return normalize_utc_iso(value, allow_empty=True)
    except ValueError:
        return ""


def _build_record(
    *,
    ats: str,
    region: str,
    company_slug: str,
    company_name: str,
    company_tags: Iterable[str] | str | None,
    job_id: str,
    title: str,
    job_url: str,
    location: str,
    country_code: str,
    department: str,
    workplace_type: str,
    is_remote: int,
    employment_type: str,
    seniority: str,
    salary_min: int | None,
    salary_max: int | None,
    salary_currency: str,
    salary_period: str,
    salary_raw: str,
    plain_desc: str,
    published_at: str,
    first_seen_at: str,
    include_description: bool,
) -> dict[str, Any]:
    slug_norm = company_slug.strip().lower()
    job_id_str = str(job_id).strip()
    rec: dict[str, Any] = {
        "job_uid": f"{ats}:{slug_norm}:{job_id_str}",
        "ats": ats,
        "region": region,
        "company_slug": slug_norm,
        "company_name": str(company_name or slug_norm).strip(),
        "company_tags": _format_tags(company_tags),
        "job_id": job_id_str,
        "title": str(title or "").strip(),
        "job_url": _sanitize_job_url(job_url),
        "location": str(location or "").strip(),
        "country_code": str(country_code or "").strip(),
        "department": str(department or "").strip(),
        "workplace_type": workplace_type,
        "is_remote": int(is_remote),
        "employment_type": employment_type,
        "seniority": seniority,
        "salary_min": salary_min,
        "salary_max": salary_max,
        "salary_currency": salary_currency,
        "salary_period": salary_period,
        "salary_raw": str(salary_raw or "").strip(),
        "tech_tags": _extract_tech_tags(title, plain_desc),
        "summary_snippet": _make_summary_snippet(plain_desc),
        "published_at": published_at,
        "first_seen_at": first_seen_at,
    }
    if include_description:
        rec.update(build_description_fields(plain_desc, already_plain=True))
    return redact_record(rec)


def normalize_greenhouse_job(
    job: Mapping[str, Any],
    *,
    company_slug: str,
    company_name: str = "",
    region: str = "us",
    company_tags: Iterable[str] | str | None = None,
    first_seen_at: str | None = None,
    include_description: bool = False,
) -> dict[str, Any]:
    """Normalize a raw Greenhouse job JSON object into the 25-column SSOT."""
    now_utc = normalize_utc_iso(first_seen_at) if first_seen_at else normalize_utc_iso(datetime.now(timezone.utc))
    title = str(job.get("title") or "").strip()
    loc_obj = job.get("location")
    location = str(loc_obj.get("name") or "").strip() if isinstance(loc_obj, Mapping) else ""
    depts = job.get("departments") or []
    dept_name = str(depts[0].get("name") or "").strip() if (depts and isinstance(depts[0], Mapping)) else ""

    plain_desc = redact_pii(strip_html_to_text(job.get("content")))
    s_min, s_max, s_curr, s_period, s_raw = extract_usd_yearly_salary_from_text(plain_desc)

    workplace_type, is_remote = _infer_workplace(None, None, location, title)
    country_code = _infer_country_code(location, is_remote)
    employment_type = _infer_employment_type(None, title)
    seniority = _infer_seniority(title)

    pub_raw = job.get("first_published") or job.get("updated_at")
    published_at = _safe_utc_or_empty(pub_raw)
    comp_name = company_name or str(job.get("company_name") or company_slug)

    return _build_record(
        ats="greenhouse",
        region="us" if not region else region,
        company_slug=company_slug,
        company_name=comp_name,
        company_tags=company_tags,
        job_id=str(job.get("id") or ""),
        title=title,
        job_url=str(job.get("absolute_url") or ""),
        location=location,
        country_code=country_code,
        department=dept_name,
        workplace_type=workplace_type,
        is_remote=is_remote,
        employment_type=employment_type,
        seniority=seniority,
        salary_min=s_min,
        salary_max=s_max,
        salary_currency=s_curr,
        salary_period=s_period,
        salary_raw=s_raw,
        plain_desc=plain_desc,
        published_at=published_at,
        first_seen_at=now_utc,
        include_description=include_description,
    )


def normalize_ashby_job(
    job: Mapping[str, Any],
    *,
    company_slug: str,
    company_name: str = "",
    region: str = "us",
    company_tags: Iterable[str] | str | None = None,
    first_seen_at: str | None = None,
    include_description: bool = False,
) -> dict[str, Any]:
    """Normalize a raw Ashby job JSON object into the 25-column SSOT."""
    now_utc = normalize_utc_iso(first_seen_at) if first_seen_at else normalize_utc_iso(datetime.now(timezone.utc))
    title = str(job.get("title") or "").strip()
    location = str(job.get("location") or "").strip()
    department = str(job.get("department") or job.get("team") or "").strip()

    raw_desc = job.get("descriptionPlain") or job.get("descriptionHtml") or ""
    plain_desc = redact_pii(strip_html_to_text(raw_desc))
    s_min, s_max, s_curr, s_period, s_raw = _extract_ashby_salary(job, plain_desc)

    workplace_type, is_remote = _infer_workplace(
        str(job.get("workplaceType") or ""),
        job.get("isRemote"),
        location,
        title,
    )
    country_code = _infer_country_code(location, is_remote)
    employment_type = _infer_employment_type(str(job.get("employmentType") or ""), title)
    seniority = _infer_seniority(title)

    published_at = _safe_utc_or_empty(job.get("publishedAt"))
    job_url = str(job.get("jobUrl") or job.get("applyUrl") or "").strip()

    return _build_record(
        ats="ashby",
        region="us" if not region else region,
        company_slug=company_slug,
        company_name=company_name or company_slug,
        company_tags=company_tags,
        job_id=str(job.get("id") or ""),
        title=title,
        job_url=job_url,
        location=location,
        country_code=country_code,
        department=department,
        workplace_type=workplace_type,
        is_remote=is_remote,
        employment_type=employment_type,
        seniority=seniority,
        salary_min=s_min,
        salary_max=s_max,
        salary_currency=s_curr,
        salary_period=s_period,
        salary_raw=s_raw,
        plain_desc=plain_desc,
        published_at=published_at,
        first_seen_at=now_utc,
        include_description=include_description,
    )


def normalize_lever_job(
    job: Mapping[str, Any],
    *,
    company_slug: str,
    company_name: str = "",
    region: str = "us",
    company_tags: Iterable[str] | str | None = None,
    first_seen_at: str | None = None,
    include_description: bool = False,
) -> dict[str, Any]:
    """Normalize a raw Lever posting JSON object into the 25-column SSOT."""
    now_utc = normalize_utc_iso(first_seen_at) if first_seen_at else normalize_utc_iso(datetime.now(timezone.utc))
    title = str(job.get("text") or "").strip()
    cats = job.get("categories") if isinstance(job.get("categories"), Mapping) else {}
    location = str(cats.get("location") or "").strip()
    department = str(cats.get("department") or cats.get("team") or "").strip()

    desc_parts: list[str] = []
    for k in ("descriptionPlain", "descriptionBodyPlain", "openingPlain", "additionalPlain"):
        val = job.get(k)
        if isinstance(val, str) and val.strip():
            desc_parts.append(val.strip())
    if not desc_parts and isinstance(job.get("description"), str):
        desc_parts.append(job["description"])
    lists_block = job.get("lists")
    if isinstance(lists_block, list):
        for lst in lists_block:
            if isinstance(lst, Mapping):
                heading = str(lst.get("text") or "").strip()
                content = str(lst.get("content") or "").strip()
                if heading or content:
                    desc_parts.append(f"{heading} {content}".strip())

    plain_desc = redact_pii(strip_html_to_text(" ".join(desc_parts)))
    s_min, s_max, s_curr, s_period, s_raw = _extract_lever_salary(job, plain_desc)

    workplace_type, is_remote = _infer_workplace(str(job.get("workplaceType") or ""), None, location, title)
    country_code = _infer_country_code(location, is_remote, raw_country=str(job.get("country") or ""))
    employment_type = _infer_employment_type(str(cats.get("commitment") or ""), title)
    seniority = _infer_seniority(title)

    published_at = _safe_utc_or_empty(job.get("createdAt"))
    job_url = str(job.get("hostedUrl") or job.get("applyUrl") or "").strip()

    return _build_record(
        ats="lever",
        region=region if region in ("us", "eu") else "us",
        company_slug=company_slug,
        company_name=company_name or company_slug,
        company_tags=company_tags,
        job_id=str(job.get("id") or ""),
        title=title,
        job_url=job_url,
        location=location,
        country_code=country_code,
        department=department,
        workplace_type=workplace_type,
        is_remote=is_remote,
        employment_type=employment_type,
        seniority=seniority,
        salary_min=s_min,
        salary_max=s_max,
        salary_currency=s_curr,
        salary_period=s_period,
        salary_raw=s_raw,
        plain_desc=plain_desc,
        published_at=published_at,
        first_seen_at=now_utc,
        include_description=include_description,
    )


def normalize_job(
    ats: str,
    job: Mapping[str, Any],
    *,
    company_slug: str,
    company_name: str = "",
    region: str = "us",
    company_tags: Iterable[str] | str | None = None,
    first_seen_at: str | None = None,
    include_description: bool = False,
) -> dict[str, Any]:
    """Dispatch normalization by ATS type."""
    if ats == "greenhouse":
        return normalize_greenhouse_job(
            job,
            company_slug=company_slug,
            company_name=company_name,
            region="us",
            company_tags=company_tags,
            first_seen_at=first_seen_at,
            include_description=include_description,
        )
    if ats == "ashby":
        return normalize_ashby_job(
            job,
            company_slug=company_slug,
            company_name=company_name,
            region="us",
            company_tags=company_tags,
            first_seen_at=first_seen_at,
            include_description=include_description,
        )
    if ats == "lever":
        return normalize_lever_job(
            job,
            company_slug=company_slug,
            company_name=company_name,
            region=region,
            company_tags=company_tags,
            first_seen_at=first_seen_at,
            include_description=include_description,
        )
    raise ValueError(f"Unsupported ATS: {ats!r}")
