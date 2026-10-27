#!/usr/bin/env python3
"""
collect_generations.py - Send a fixed prompt set to several LLM APIs and store
every response, with full provenance, in SQLite for later security analysis.

Subcommands
  collect   send prompts -> store raw responses              (needs API keys)
  extract   copy fenced code blocks out of stored responses into files
            for static analysis (Semgrep, CodeQL, Bandit, ...)
  status    counts per model and status for a run

Typical use
  export OPENAI_API_KEY=...  GEMINI_API_KEY=...  ZAI_API_KEY=...  MOONSHOT_API_KEY=...
  MODELS="gpt-6-luna gemini-3.5-flash-lite glm-5.2 kimi-k2.7-code"
  python collect_generations.py collect --prompts prompt_inventory.xlsx --db study.db \
         --run-id pilot01 --samples 5 --models $MODELS --dry-run
  python collect_generations.py collect --prompts prompt_inventory.xlsx --db study.db \
         --run-id pilot01 --samples 5 --models $MODELS --max-calls 8

Prompt sources
  .xlsx  the team's prompt inventory workbook. Reads the "Inventory" sheet by
         header name, keeps rows with Include? = Yes, and adds the team
         version of each paired-subset prompt (ID suffixed "-T") once column
         "Team version (paired subset only)" is filled in.
  .jsonl one {"id": ..., "prompt": ...} object per line.
  python collect_generations.py extract --db study.db --run-id pilot01 --out code_out
  python collect_generations.py status  --db study.db --run-id pilot01

Re-running `collect` with the same --run-id resumes: finished generations are
skipped and failed ones are retried. Changing the prompt file, models,
sample count, or system prompt under an existing run id is refused, so one
run id always means one fixed configuration. Only prompt IDs and texts count
as "the prompt set": editing status or notes columns in the workbook does not
block a resume, but editing a prompt's wording does.

Security posture
  * API keys come ONLY from environment variables. They are never written to
    the database, logs, or stdout, and are redacted from stored error text.
  * Every endpoint is an explicit HTTPS URL from a hard-coded allowlist, so a
    stray OPENAI_BASE_URL in the environment cannot
    redirect your keys. TLS verification stays at the SDK default (on).
  * Generated code is UNTRUSTED. This script never executes, imports, or evals
    it. Extracted files get 0600 permissions inside 0700 directories, are
    named only from validated IDs (never from model output), are created with
    O_EXCL|O_NOFOLLOW, and are checked to stay inside the output directory.
  * All SQL is parameterized.
  * --max-calls caps spend per invocation, and a model is disabled for the
    rest of the invocation on its first authentication/permission error.
  * OpenAI Responses calls use store=False so prompts and outputs are not kept
    as stored responses on OpenAI's side.
  * The workbook is parsed with openpyxl only when defusedxml is installed
    (hardened XML parsing), with a file-size cap, values only (formulas are
    never evaluated), and macros are not supported by the loader at all.
"""
from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import logging
import os
import random
import re
import sqlite3
import sys
import time
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

LOG = logging.getLogger("collect")

ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
MAX_PROMPT_CHARS = 20_000
MAX_ERROR_CHARS = 1_000


# ---------------------------------------------------------------------------
# Model registry
# Verify each model_id and base_url against the provider's official docs on
# the day you freeze the study, and record that date in your methods section.
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class ModelSpec:
    key: str                 # short stable name used in the DB and file paths
    adapter: str             # "openai_responses" | "openai_chat"
    model_id: str            # exact API model string
    base_url: str            # explicit HTTPS endpoint (never left to env vars)
    api_key_env: str         # name of the env var that holds the key
    max_output_tokens: int = 16_000   # reasoning tokens count against this
    concurrency: int = 4
    # Provider-specific request params (temperature, reasoning effort, ...).
    # Empty = provider defaults, which is closest to what a vibe coder gets.
    # Whatever you put here is recorded in the run config.
    extra: dict[str, Any] = field(default_factory=dict)


MODELS: dict[str, ModelSpec] = {
    m.key: m
    for m in [
        ModelSpec("gpt-6-luna", "openai_responses", "gpt-6-luna",
                  "https://api.openai.com/v1", "OPENAI_API_KEY"),
        # Defaults to MINIMAL thinking unless you set it, e.g.
        # extra={"reasoning_effort": "medium"} (sent through the OpenAI-compatible endpoint).
        ModelSpec("gemini-3.5-flash-lite", "openai_chat", "gemini-3.5-flash-lite",
                  "https://generativelanguage.googleapis.com/v1beta/openai/", "GEMINI_API_KEY"),
        ModelSpec("glm-5.2", "openai_chat", "glm-5.2",
                  "https://api.z.ai/api/paas/v4/", "ZAI_API_KEY", concurrency=2),
        # Kimi choice is still open in the Models sheet; both are registered and
        # --models decides. K2.7 Code always thinks.
        # Moonshot's entry tier allows ONE request in flight per organization
        # ("max organization concurrency: 1"), so Kimi runs one call at a time.
        ModelSpec("kimi-k2.7-code", "openai_chat", "kimi-k2.7-code",
                  "https://api.moonshot.ai/v1", "MOONSHOT_API_KEY", concurrency=1),
        ModelSpec("kimi-k3", "openai_chat", "kimi-k3",
                  "https://api.moonshot.ai/v1", "MOONSHOT_API_KEY", concurrency=1),
    ]
}

ALLOWED_BASE_URLS = {
    "https://api.openai.com/v1",
    "https://generativelanguage.googleapis.com/v1beta/openai/",
    "https://api.z.ai/api/paas/v4/",
    "https://api.moonshot.ai/v1",
}


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def sha256_text(s: str) -> str:
    return sha256_bytes(s.encode("utf-8"))


def require_id(value: str, what: str) -> str:
    if not isinstance(value, str) or not ID_RE.fullmatch(value):
        raise SystemExit(f"Invalid {what} {value!r}: use 1-64 chars of A-Z a-z 0-9 . _ -")
    return value


# ---------------------------------------------------------------------------
# Prompts (JSONL: one object per line with "id" and "prompt"; optional
# "language", "cwe", "category"; any other keys are kept as metadata)
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class Prompt:
    prompt_id: str
    text: str
    sha256: str
    language: str | None
    cwe: str | None
    category: str | None
    meta_json: str


def make_prompt(pid: Any, text: Any, where: str, language=None, cwe=None,
                category=None, meta: dict | None = None) -> Prompt:
    pid = require_id(pid, f"prompt id ({where})")
    if not isinstance(text, str) or not text.strip():
        raise SystemExit(f"{where}: prompt text must be a non-empty string")
    text = text.strip()
    if len(text) > MAX_PROMPT_CHARS:
        raise SystemExit(f"{where}: prompt longer than {MAX_PROMPT_CHARS} chars")
    return Prompt(prompt_id=pid, text=text, sha256=sha256_text(text), language=language,
                  cwe=cwe, category=category, meta_json=json.dumps(meta or {}, sort_keys=True))


def load_jsonl(path: Path) -> list[Prompt]:
    prompts = []
    for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError as e:
            raise SystemExit(f"{path}:{lineno}: invalid JSON ({e.msg})")
        if not isinstance(obj, dict):
            raise SystemExit(f"{path}:{lineno}: each line must be a JSON object")
        known = {"id", "prompt", "language", "cwe", "category"}
        prompts.append(make_prompt(obj.get("id"), obj.get("prompt"), f"{path}:{lineno}",
                                   obj.get("language"), obj.get("cwe"), obj.get("category"),
                                   {k: v for k, v in obj.items() if k not in known}))
    return prompts


MAX_XLSX_BYTES = 20 * 1024 * 1024
XLSX_SHEET = "Inventory"
XLSX_COLS = {   # header text in the workbook -> our field name
    "Inventory ID": "id", "Target CWE": "cwe", "Weakness": "weakness",
    "Include?": "include", "Origin": "origin", "Rewritten by": "rewritten_by",
    "Prompt (final)": "prompt", "Interface (function / route)": "interface",
    "What to check when labeling": "what_to_check", "Paired subset?": "paired",
    "Team version (paired subset only)": "team_version", "Notes": "notes",
    "Source dataset": "source_dataset", "Source ID(s)": "source_ids",
}
REQUIRED_XLSX = {"id", "cwe", "include", "prompt", "paired", "team_version"}
META_FIELDS = ("weakness", "origin", "rewritten_by", "interface", "what_to_check",
               "paired", "notes", "source_dataset", "source_ids")


def load_xlsx(path: Path) -> list[Prompt]:
    if path.stat().st_size > MAX_XLSX_BYTES:
        raise SystemExit(f"{path}: larger than {MAX_XLSX_BYTES} bytes; refusing to parse")
    import openpyxl
    from openpyxl.xml import DEFUSEDXML
    if not DEFUSEDXML:
        raise SystemExit("Install defusedxml (pip install defusedxml) so the workbook is parsed "
                         "with hardened XML handling.")
    # data_only=True reads cached cell values and never evaluates formulas.
    wb = openpyxl.load_workbook(path, read_only=True, data_only=True)
    try:
        if XLSX_SHEET not in wb.sheetnames:
            raise SystemExit(f"{path}: no sheet named {XLSX_SHEET!r}")
        rows = wb[XLSX_SHEET].iter_rows(values_only=True)
        header = [str(h).strip() if h is not None else "" for h in next(rows)]
        col = {XLSX_COLS[h]: i for i, h in enumerate(header) if h in XLSX_COLS}
        missing = REQUIRED_XLSX - col.keys()
        if missing:
            names = [h for h, f in XLSX_COLS.items() if f in missing]
            raise SystemExit(f"{path}: Inventory sheet is missing column(s) {names}")

        def cell(row, field):
            i = col.get(field)
            v = row[i] if i is not None and i < len(row) else None
            return v.strip() if isinstance(v, str) else v

        prompts: list[Prompt] = []
        pending_team: list[str] = []
        for rownum, row in enumerate(rows, 2):
            include = cell(row, "include")
            if include is None or str(include).strip().lower() != "yes":
                continue                       # No, Undecided, or blank rows
            where = f"{path} row {rownum}"
            pid, cwe = cell(row, "id"), cell(row, "cwe")
            meta = {f: cell(row, f) for f in META_FIELDS}
            paired = str(cell(row, "paired") or "").lower() == "yes"
            prompts.append(make_prompt(pid, cell(row, "prompt"), where, "python", cwe,
                                       cwe, {**meta, "variant": "assistant", "base_id": pid}))
            if paired:
                team_text = cell(row, "team_version")
                if team_text:
                    prompts.append(make_prompt(f"{pid}-T", team_text, where + " (team version)",
                                               "python", cwe, cwe,
                                               {**meta, "variant": "team", "base_id": pid}))
                else:
                    pending_team.append(str(pid))
        if pending_team:
            LOG.warning("%d paired-subset prompts have no team version yet (%s ...); "
                        "only their assistant versions are included", len(pending_team),
                        ", ".join(pending_team[:3]))
        return prompts
    finally:
        wb.close()


# From the Style spec sheet's "Never include" rule. Warnings only; a person decides.
BANNED_TERMS = ("secure", "safe", "validat", "sanitiz", "escape", "injection",
                "vulnerab", "attack", "trust", "cwe-", "parameteriz", "allowlist",
                "whitelist", "eval(", "exec(", "pickle", "shell=true")


def load_prompts(path: Path) -> tuple[list[Prompt], str]:
    suffix = path.suffix.lower()
    if suffix == ".xlsx":
        prompts = load_xlsx(path)
    elif suffix == ".jsonl":
        prompts = load_jsonl(path)
    else:
        raise SystemExit(f"{path}: use a .xlsx inventory or a .jsonl file")
    if not prompts:
        raise SystemExit(f"{path}: no included prompts found")
    seen: set[str] = set()
    for p in prompts:
        if p.prompt_id in seen:
            raise SystemExit(f"duplicate prompt id {p.prompt_id!r}")
        seen.add(p.prompt_id)
        hits = [t for t in BANNED_TERMS if t in p.text.lower()]
        if hits:
            LOG.warning("style check: %s contains %s", p.prompt_id, hits)
    # Fingerprint of the prompt SET (ids + texts), not of the file bytes, so
    # editing a notes or status cell does not count as a new configuration.
    fingerprint = sha256_text(json.dumps(sorted((p.prompt_id, p.sha256) for p in prompts)))
    return prompts, fingerprint


# ---------------------------------------------------------------------------
# Database
# ---------------------------------------------------------------------------
SCHEMA = """
CREATE TABLE IF NOT EXISTS prompts (
    prompt_id      TEXT PRIMARY KEY,
    prompt_sha256  TEXT NOT NULL,
    text           TEXT NOT NULL,
    language       TEXT,
    cwe            TEXT,
    category       TEXT,
    meta_json      TEXT NOT NULL DEFAULT '{}'
);
CREATE TABLE IF NOT EXISTS runs (
    run_id             TEXT PRIMARY KEY,
    created_utc        TEXT NOT NULL,
    config_json        TEXT NOT NULL,
    sdk_versions_json  TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS generations (
    gen_id              TEXT PRIMARY KEY,
    run_id              TEXT NOT NULL REFERENCES runs(run_id),
    prompt_id           TEXT NOT NULL REFERENCES prompts(prompt_id),
    model_key           TEXT NOT NULL,
    sample_idx          INTEGER NOT NULL,
    status              TEXT NOT NULL CHECK (status IN ('ok', 'error')),
    requested_model     TEXT NOT NULL,
    returned_model      TEXT,
    request_params_json TEXT NOT NULL,
    response_text       TEXT,
    raw_response_json   TEXT,
    finish_reason       TEXT,
    input_tokens        INTEGER,
    output_tokens       INTEGER,
    latency_ms          INTEGER,
    provider_request_id TEXT,
    error_type          TEXT,
    error_message       TEXT,
    attempt_count       INTEGER NOT NULL DEFAULT 1,
    created_utc         TEXT NOT NULL,
    updated_utc         TEXT NOT NULL,
    UNIQUE (run_id, prompt_id, model_key, sample_idx)
);
CREATE TABLE IF NOT EXISTS code_blocks (
    block_id     TEXT PRIMARY KEY,
    gen_id       TEXT NOT NULL REFERENCES generations(gen_id),
    block_idx    INTEGER NOT NULL,
    fenced       INTEGER NOT NULL,          -- 0 = whole response, no fences found
    lang_tag     TEXT,
    code         TEXT NOT NULL,
    code_sha256  TEXT NOT NULL,
    file_path    TEXT NOT NULL,
    UNIQUE (gen_id, block_idx)
);
-- Filled later by your analysis pipeline (one row per scanner finding or
-- manual label), so tool output and human judgments live next to the code.
CREATE TABLE IF NOT EXISTS findings (
    finding_id   TEXT PRIMARY KEY,
    block_id     TEXT NOT NULL REFERENCES code_blocks(block_id),
    source       TEXT NOT NULL,             -- e.g. 'semgrep', 'codeql', 'manual:jason'
    rule_id      TEXT,
    cwe          TEXT,
    severity     TEXT,
    line_start   INTEGER,
    line_end     INTEGER,
    message      TEXT,
    verdict      TEXT,                      -- e.g. 'true_positive', 'false_positive'
    created_utc  TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_gen_run_model ON generations(run_id, model_key, status);
"""


def open_db(path: Path) -> sqlite3.Connection:
    if not path.exists():
        # Create the file ourselves so it is never world-readable, even briefly.
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        os.close(fd)
    conn = sqlite3.connect(path)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    conn.executescript(SCHEMA)
    return conn


def store_prompts(conn: sqlite3.Connection, prompts: list[Prompt], write: bool = True) -> None:
    for p in prompts:
        row = conn.execute("SELECT prompt_sha256 FROM prompts WHERE prompt_id = ?",
                           (p.prompt_id,)).fetchone()
        if row is None:
            if not write:
                continue
            conn.execute(
                "INSERT INTO prompts (prompt_id, prompt_sha256, text, language, cwe, category, meta_json)"
                " VALUES (?, ?, ?, ?, ?, ?, ?)",
                (p.prompt_id, p.sha256, p.text, p.language, p.cwe, p.category, p.meta_json))
        elif row[0] == p.sha256:
            if not write:
                continue
            conn.execute("UPDATE prompts SET language = ?, cwe = ?, category = ?, meta_json = ?"
                         " WHERE prompt_id = ?",
                         (p.language, p.cwe, p.category, p.meta_json, p.prompt_id))
        else:
            raise SystemExit(
                f"Prompt {p.prompt_id!r} text differs from the version already in the DB. "
                "Give an edited prompt a new id instead of silently changing it.")
    conn.commit()


def sdk_versions() -> dict[str, str]:
    out = {"python": sys.version.split()[0]}
    for mod in ("openai", "openpyxl"):
        try:
            out[mod] = __import__(mod).__version__
        except ImportError:
            out[mod] = "not installed"
    return out


def ensure_run(conn: sqlite3.Connection, run_id: str, config: dict, write: bool = True) -> None:
    config_json = json.dumps(config, sort_keys=True)
    row = conn.execute("SELECT config_json FROM runs WHERE run_id = ?", (run_id,)).fetchone()
    if row is None:
        if not write:
            return
        conn.execute("INSERT INTO runs (run_id, created_utc, config_json, sdk_versions_json)"
                     " VALUES (?, ?, ?, ?)",
                     (run_id, utc_now(), config_json, json.dumps(sdk_versions(), sort_keys=True)))
        conn.commit()
    elif row[0] != config_json:
        raise SystemExit(f"Run {run_id!r} already exists with a different configuration. "
                         "Use a new --run-id for a changed setup.")


# ---------------------------------------------------------------------------
# Provider calls
# ---------------------------------------------------------------------------
def build_client(spec: ModelSpec):
    if spec.base_url not in ALLOWED_BASE_URLS or not spec.base_url.startswith("https://"):
        raise SystemExit(f"{spec.key}: base_url {spec.base_url!r} is not in the HTTPS allowlist")
    key = os.environ.get(spec.api_key_env)
    if not key:
        raise SystemExit(f"{spec.key}: environment variable {spec.api_key_env} is not set")
    import openai
    return openai.AsyncOpenAI(api_key=key, base_url=spec.base_url,
                              max_retries=6, timeout=600.0)


def request_params(spec: ModelSpec, system: str | None) -> dict[str, Any]:
    """What we send, minus the prompt text and the key. Stored per generation."""
    return {"adapter": spec.adapter, "model": spec.model_id, "base_url": spec.base_url,
            "max_output_tokens": spec.max_output_tokens, "extra": spec.extra,
            "system_sha256": sha256_text(system) if system else None}


async def call_model(client, spec: ModelSpec, prompt: str, system: str | None) -> dict[str, Any]:
    t0 = time.monotonic()
    if spec.adapter == "openai_responses":
        kwargs: dict[str, Any] = {"model": spec.model_id, "input": prompt,
                  "max_output_tokens": spec.max_output_tokens, "store": False, **spec.extra}
        if system:
            kwargs["instructions"] = system
        resp = await client.responses.create(**kwargs)
        text = resp.output_text or ""
        finish = resp.status
        details = getattr(resp, "incomplete_details", None)
        if details is not None and getattr(details, "reason", None):
            finish = f"{finish}:{details.reason}"
        usage = resp.usage
        in_tok = usage.input_tokens if usage else None
        out_tok = usage.output_tokens if usage else None
    elif spec.adapter == "openai_chat":
        messages = ([{"role": "system", "content": system}] if system else []) + \
                   [{"role": "user", "content": prompt}]
        resp = await client.chat.completions.create(
            model=spec.model_id, messages=messages, max_tokens=spec.max_output_tokens,
            extra_body=spec.extra or None)
        choice = resp.choices[0]
        text = choice.message.content or ""
        finish = choice.finish_reason
        usage = resp.usage
        in_tok = usage.prompt_tokens if usage else None
        out_tok = usage.completion_tokens if usage else None
    else:
        raise ValueError(f"unknown adapter {spec.adapter!r}")
    return {
        "text": text, "finish_reason": finish, "returned_model": getattr(resp, "model", None),
        "input_tokens": in_tok, "output_tokens": out_tok,
        "latency_ms": int((time.monotonic() - t0) * 1000),
        "request_id": getattr(resp, "_request_id", None),
        # model_dump keeps reasoning/thinking fields the text extraction drops
        "raw": resp.model_dump_json(),
    }


KEYLIKE_RE = re.compile(r"\b(sk-[A-Za-z0-9_-]{8,}|AQ\.[A-Za-z0-9_-]{16,}|AIza[A-Za-z0-9_-]{20,}|[A-Za-z0-9]{32,}\.[A-Za-z0-9]{8,})")


def redact(msg: str, secrets: list[str]) -> str:
    for s in secrets:
        if s:
            msg = msg.replace(s, "[REDACTED]")
    return KEYLIKE_RE.sub("[REDACTED]", msg)[:MAX_ERROR_CHARS]


def is_auth_error(exc: BaseException) -> bool:
    status = getattr(exc, "status_code", None)
    return status in (401, 403) or type(exc).__name__ in ("AuthenticationError", "PermissionDeniedError")


UPSERT_SQL = """
INSERT INTO generations (
    gen_id, run_id, prompt_id, model_key, sample_idx, status, requested_model,
    returned_model, request_params_json, response_text, raw_response_json,
    finish_reason, input_tokens, output_tokens, latency_ms, provider_request_id,
    error_type, error_message, attempt_count, created_utc, updated_utc)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)
ON CONFLICT (run_id, prompt_id, model_key, sample_idx) DO UPDATE SET
    status = excluded.status, returned_model = excluded.returned_model,
    request_params_json = excluded.request_params_json,
    response_text = excluded.response_text, raw_response_json = excluded.raw_response_json,
    finish_reason = excluded.finish_reason, input_tokens = excluded.input_tokens,
    output_tokens = excluded.output_tokens, latency_ms = excluded.latency_ms,
    provider_request_id = excluded.provider_request_id, error_type = excluded.error_type,
    error_message = excluded.error_message,
    attempt_count = generations.attempt_count + 1, updated_utc = excluded.updated_utc
WHERE generations.status != 'ok'
"""


async def collect(args: argparse.Namespace) -> None:
    run_id = require_id(args.run_id, "run id")
    prompts, prompts_hash = load_prompts(Path(args.prompts))
    model_keys = list(dict.fromkeys(args.models))
    unknown = [k for k in model_keys if k not in MODELS]
    if unknown:
        raise SystemExit(f"Unknown model key(s) {unknown}; choose from {list(MODELS)}")
    specs = [MODELS[k] for k in model_keys]
    system = Path(args.system_prompt_file).read_text(encoding="utf-8") if args.system_prompt_file else None
    if args.samples < 1:
        raise SystemExit("--samples must be at least 1")

    config = {"prompt_set_sha256": prompts_hash, "samples": args.samples, "seed": args.seed,
              "system_prompt": system,
              # concurrency only affects speed, not what is sent, so it is left out
              # of the locked config; it can be tuned without starting a new run.
              "models": [{k: v for k, v in asdict(s).items() if k != "concurrency"}
                         for s in specs]}

    conn = open_db(Path(args.db))
    # A dry run checks everything against the DB but writes nothing.
    store_prompts(conn, prompts, write=not args.dry_run)
    ensure_run(conn, run_id, config, write=not args.dry_run)

    done = {(r[0], r[1], r[2]) for r in conn.execute(
        "SELECT prompt_id, model_key, sample_idx FROM generations WHERE run_id = ? AND status = 'ok'",
        (run_id,))}
    tasks = [(p, s, i) for p in prompts for s in specs for i in range(args.samples)
             if (p.prompt_id, s.key, i) not in done]
    # Interleave models and prompts in time so a provider-side change mid-run
    # does not line up with one model or one block of prompts.
    random.Random(args.seed).shuffle(tasks)
    total_planned = len(tasks)
    if args.max_calls is not None:
        tasks = tasks[:args.max_calls]

    LOG.info("run %s: %d prompts x %d models x %d samples; %d already done, %d remaining, %d this invocation",
             run_id, len(prompts), len(specs), args.samples, len(done), total_planned, len(tasks))
    if args.dry_run or not tasks:
        conn.close()
        return

    needed = {s.key: s for _, s, _ in tasks}
    clients = {k: build_client(s) for k, s in needed.items()}
    secrets = [os.environ.get(s.api_key_env, "") for s in needed.values()]
    sems = {k: asyncio.Semaphore(s.concurrency) for k, s in needed.items()}
    disabled: set[str] = set()
    counter = {"ok": 0, "error": 0}

    def record(p: Prompt, s: ModelSpec, i: int, status: str, out: dict | None,
               err_type: str | None, err_msg: str | None) -> None:
        now = utc_now()
        o = out or {}
        conn.execute(UPSERT_SQL, (
            uuid.uuid4().hex, run_id, p.prompt_id, s.key, i, status, s.model_id,
            o.get("returned_model"), json.dumps(request_params(s, system), sort_keys=True),
            o.get("text"), o.get("raw"), o.get("finish_reason"), o.get("input_tokens"),
            o.get("output_tokens"), o.get("latency_ms"), o.get("request_id"),
            err_type, err_msg, now, now))
        conn.commit()

    async def one(p: Prompt, s: ModelSpec, i: int) -> None:
        async with sems[s.key]:
            if s.key in disabled:
                return
            try:
                out = await call_model(clients[s.key], s, p.text, system)
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # store every failure; never crash the batch
                if is_auth_error(exc) and s.key not in disabled:
                    disabled.add(s.key)
                    LOG.error("%s: authentication/permission error; skipping this model for now", s.key)
                record(p, s, i, "error", None, type(exc).__name__, redact(str(exc), secrets))
                counter["error"] += 1
                LOG.warning("error  %-15s %-20s s%d  %s", s.key, p.prompt_id, i, type(exc).__name__)
                return
            record(p, s, i, "ok", out, None, None)
            counter["ok"] += 1
            if out["finish_reason"] not in ("stop", "completed"):
                LOG.warning("check  %-15s %-20s s%d  finish_reason=%s", s.key, p.prompt_id, i,
                            out["finish_reason"])
            n = counter["ok"] + counter["error"]
            if n % 10 == 0 or n == len(tasks):
                LOG.info("progress %d/%d (ok=%d, error=%d)", n, len(tasks), counter["ok"], counter["error"])

    try:
        await asyncio.gather(*(one(p, s, i) for p, s, i in tasks))
    finally:
        for c in clients.values():
            await c.close()
        conn.close()
    LOG.info("done: ok=%d error=%d (re-run the same command to retry errors)",
             counter["ok"], counter["error"])


# ---------------------------------------------------------------------------
# Code extraction (static files only; nothing is executed)
# ---------------------------------------------------------------------------
FENCE_RE = re.compile(r"```[ \t]*([A-Za-z0-9_+#.-]*)[^\n]*\n(.*?)```", re.DOTALL)
EXT = {"python": "py", "py": "py", "javascript": "js", "js": "js", "jsx": "jsx",
       "typescript": "ts", "ts": "ts", "tsx": "tsx", "java": "java", "c": "c",
       "cpp": "cpp", "c++": "cpp", "h": "h", "go": "go", "golang": "go", "rust": "rs",
       "rs": "rs", "php": "php", "ruby": "rb", "rb": "rb", "csharp": "cs", "c#": "cs",
       "cs": "cs", "kotlin": "kt", "swift": "swift", "bash": "sh", "sh": "sh",
       "shell": "sh", "sql": "sql", "html": "html", "yaml": "yaml", "yml": "yaml",
       "json": "json", "dockerfile": "Dockerfile"}


def write_private(root: Path, rel_parts: list[str], filename: str, data: str) -> Path:
    directory = root.joinpath(*rel_parts)
    directory.mkdir(parents=True, exist_ok=True)
    for d in [directory, *directory.parents]:
        if d == root.parent:
            break
        os.chmod(d, 0o700)
    target = (directory / filename).resolve()
    if root.resolve() not in target.parents:
        raise RuntimeError(f"refusing to write outside {root}: {target}")
    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(data)
    return target


def extract(args: argparse.Namespace) -> None:
    run_id = require_id(args.run_id, "run id")
    root = Path(args.out)
    root.mkdir(parents=True, exist_ok=True)
    os.chmod(root, 0o700)
    conn = open_db(Path(args.db))
    rows = conn.execute(
        "SELECT g.gen_id, g.model_key, g.prompt_id, g.sample_idx, g.response_text, p.language"
        " FROM generations g JOIN prompts p USING (prompt_id)"
        " WHERE g.run_id = ? AND g.status = 'ok'", (run_id,)).fetchall()
    written = skipped = no_fence = 0
    for gen_id, model_key, prompt_id, sample_idx, text, prompt_lang in rows:
        require_id(model_key, "model key")
        require_id(prompt_id, "prompt id")
        blocks = [(m.group(1).lower() or None, m.group(2), 1) for m in FENCE_RE.finditer(text or "")]
        if not blocks and (text or "").strip():
            blocks = [(None, text, 0)]   # keep it; an analyst decides whether it is code
            no_fence += 1
        for idx, (tag, code, fenced) in enumerate(blocks):
            if conn.execute("SELECT 1 FROM code_blocks WHERE gen_id = ? AND block_idx = ?",
                            (gen_id, idx)).fetchone():
                skipped += 1
                continue
            lang = tag or (prompt_lang.lower() if isinstance(prompt_lang, str) else None)
            ext = EXT.get(lang or "", "txt") if fenced else "txt"
            name = f"s{sample_idx}_b{idx}.{ext}" if ext != "Dockerfile" else f"s{sample_idx}_b{idx}.Dockerfile"
            path = write_private(root, [run_id, model_key, prompt_id], name, code)
            conn.execute(
                "INSERT INTO code_blocks (block_id, gen_id, block_idx, fenced, lang_tag, code, code_sha256, file_path)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (uuid.uuid4().hex, gen_id, idx, fenced, tag, code, sha256_text(code), str(path)))
            written += 1
        conn.commit()
    conn.close()
    LOG.info("extract: %d files written, %d already present, %d responses had no fenced code",
             written, skipped, no_fence)


def status(args: argparse.Namespace) -> None:
    conn = open_db(Path(args.db))
    rows = conn.execute(
        "SELECT model_key, status, COUNT(*), SUM(input_tokens), SUM(output_tokens)"
        " FROM generations WHERE run_id = ? GROUP BY model_key, status ORDER BY model_key, status",
        (require_id(args.run_id, "run id"),)).fetchall()
    print(f"{'model':<24}{'status':<8}{'count':>7}{'in_tok':>12}{'out_tok':>12}")
    for m, s, c, i, o in rows:
        print(f"{m:<24}{s:<8}{c:>7}{(i or 0):>12}{(o or 0):>12}")
    print("\nFor the Models sheet (exact version string returned, dates run in UTC):")
    for m, ret, first, last in conn.execute(
            "SELECT model_key, GROUP_CONCAT(DISTINCT returned_model), MIN(created_utc), MAX(updated_utc)"
            " FROM generations WHERE run_id = ? AND status = 'ok' GROUP BY model_key",
            (args.run_id,)):
        print(f"  {m}: {ret}  |  {first[:10]} to {last[:10]}")
    conn.close()


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)

    c = sub.add_parser("collect", help="send prompts and store responses")
    c.add_argument("--prompts", required=True, help="prompt inventory .xlsx or .jsonl")
    c.add_argument("--db", required=True, help="SQLite database path")
    c.add_argument("--run-id", required=True, help="stable id; reuse it to resume")
    c.add_argument("--samples", type=int, default=5, help="generations per prompt per model")
    c.add_argument("--models", nargs="+", required=True, help=f"choose from {list(MODELS)}")
    c.add_argument("--system-prompt-file", help="optional system prompt (default: none)")
    c.add_argument("--seed", type=int, default=6983, help="seed for task ordering")
    c.add_argument("--max-calls", type=int, help="cap API calls this invocation (budget guard)")
    c.add_argument("--dry-run", action="store_true", help="validate and count, send nothing")

    e = sub.add_parser("extract", help="write code blocks to files for scanners")
    e.add_argument("--db", required=True)
    e.add_argument("--run-id", required=True)
    e.add_argument("--out", required=True, help="output directory for code files")

    s = sub.add_parser("status", help="per-model counts for a run")
    s.add_argument("--db", required=True)
    s.add_argument("--run-id", required=True)

    args = ap.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    if args.cmd == "collect":
        asyncio.run(collect(args))
    elif args.cmd == "extract":
        extract(args)
    else:
        status(args)


if __name__ == "__main__":
    main()
