"""Jelly/Codex hardening policy for source-only OmniVoice runs.

This module is intentionally dependency-light and fail-closed.  The upstream
project is a local desktop app, but Jelly uses it as an agent-facing tool.  That
changes the threat model: every network fetch, package/model install, voice
clone, marketplace import, and runtime env write must be an explicit opt-in.

Default policy:
  - hardening is ON unless ``OMNIVOICE_JELLY_HARDEN=0``;
  - all non-loopback HTTP clients are rejected by middleware;
  - risky capabilities require their own ``OMNIVOICE_ALLOW_*`` flag;
  - voice-cloning/import flows require a rights/consent acknowledgement.
"""

from __future__ import annotations

import ipaddress
import os
from pathlib import PurePosixPath
from typing import Iterable
from urllib.parse import urlparse
import zipfile

from fastapi import HTTPException, Request
from fastapi.responses import JSONResponse


_TRUE = {"1", "true", "yes", "on"}
_FALSE = {"0", "false", "no", "off"}

_AUDIO_EXTS = {
    ".wav",
    ".mp3",
    ".flac",
    ".m4a",
    ".aac",
    ".ogg",
    ".opus",
    ".webm",
    ".wma",
}

_THUMB_EXTS = {".jpg", ".jpeg", ".png", ".webp"}
_YOUTUBE_HOSTS = {"youtube.com", "youtu.be"}


def env_truthy(name: str, default: bool = False) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    value = raw.strip().lower()
    if value in _TRUE:
        return True
    if value in _FALSE:
        return False
    return default


def hardening_enabled() -> bool:
    return not env_truthy("OMNIVOICE_JELLY_HARDEN_DISABLED") and env_truthy(
        "OMNIVOICE_JELLY_HARDEN", True
    )


def gate_enabled(env_key: str) -> bool:
    return env_truthy(env_key, False)


def require_gate(env_key: str, action: str) -> None:
    """Require a dedicated opt-in flag while Jelly hardening is enabled."""

    if hardening_enabled() and not gate_enabled(env_key):
        raise HTTPException(
            status_code=403,
            detail=f"Jelly policy: {action} disabled unless {env_key}=1",
        )


def require_voice_rights(ack: bool | str | None) -> None:
    """Require explicit rights/consent acknowledgement for voice-clone flows."""

    if not hardening_enabled():
        return
    if isinstance(ack, str):
        ok = ack.strip().lower() in _TRUE
    else:
        ok = bool(ack)
    if not ok:
        raise HTTPException(
            status_code=403,
            detail=(
                "Jelly policy: voice cloning/import requires rights_confirmed=true "
                "for the speaker/audio."
            ),
        )


def is_loopback_host(host: str | None) -> bool:
    if not host:
        return False
    host = host.strip().lower().strip("[]")
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def require_loopback_request(request: Request) -> None:
    host = request.client.host if request.client else None
    if hardening_enabled() and not is_loopback_host(host):
        raise HTTPException(status_code=403, detail="Jelly policy: loopback client required")


class JellyLoopbackOnlyMiddleware:
    """ASGI middleware that rejects all non-loopback HTTP clients in harden mode."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope.get("type") != "http" or not hardening_enabled():
            return await self.app(scope, receive, send)

        client = scope.get("client")
        host = client[0] if client else None
        if is_loopback_host(host):
            return await self.app(scope, receive, send)

        resp = JSONResponse(
            {"detail": "Jelly policy: loopback client required"},
            status_code=403,
        )
        return await resp(scope, receive, send)


def safe_cors_origins(default_origins: Iterable[str]) -> list[str]:
    """Clamp CORS origins to desktop/loopback origins unless explicitly unlocked."""

    if not hardening_enabled() or gate_enabled("OMNIVOICE_ALLOW_CUSTOM_CORS"):
        return [o.strip() for o in default_origins if o and o.strip()]
    origins: list[str] = []
    for origin in default_origins:
        origin = (origin or "").strip()
        if not origin:
            continue
        parsed = urlparse(origin)
        if origin in {"tauri://localhost", "http://tauri.localhost"}:
            origins.append(origin)
        elif parsed.scheme in {"http", "https"} and is_loopback_host(parsed.hostname):
            origins.append(origin)
    return origins


def validate_youtube_url(value: str) -> str:
    parsed = urlparse((value or "").strip())
    host = (parsed.hostname or "").lower()
    if parsed.scheme not in {"http", "https"}:
        raise HTTPException(status_code=400, detail="Only http(s) URLs are allowed.")
    if host == "youtu.be" or host == "youtube.com" or host.endswith(".youtube.com"):
        return value.strip()
    raise HTTPException(
        status_code=400,
        detail="Jelly policy: only YouTube URLs are allowed for this ingest path.",
    )


def enforce_generation_limits(
    text: str,
    *,
    steps: int | None = None,
    speed: float | None = None,
    duration: float | None = None,
    env_prefix: str = "OMNIVOICE",
) -> None:
    if not hardening_enabled():
        return
    max_chars = int(os.environ.get(f"{env_prefix}_MAX_TEXT_CHARS", "1000"))
    max_steps = int(os.environ.get(f"{env_prefix}_MAX_STEPS", "16"))
    max_duration = float(os.environ.get(f"{env_prefix}_MAX_GENERATION_SECONDS", "30"))
    if len(text or "") > max_chars:
        raise HTTPException(
            status_code=413,
            detail=f"Jelly policy: text too long ({len(text)} > {max_chars} chars).",
        )
    if steps is not None and (steps < 1 or steps > max_steps):
        raise HTTPException(
            status_code=400,
            detail=f"Jelly policy: num_step must be between 1 and {max_steps}.",
        )
    if speed is not None and not (0.5 <= float(speed) <= 2.0):
        raise HTTPException(
            status_code=400,
            detail="Jelly policy: speed must be between 0.5 and 2.0.",
        )
    if duration is not None and float(duration) > max_duration:
        raise HTTPException(
            status_code=400,
            detail=f"Jelly policy: duration must be <= {max_duration} seconds.",
        )


def validate_audio_upload(
    filename: str | None,
    content: bytes,
    *,
    max_env: str = "OMNIVOICE_MAX_AUDIO_UPLOAD_BYTES",
    default_max: int = 50 * 1024 * 1024,
) -> str:
    """Validate an uploaded audio blob and return a safe extension."""

    max_bytes = int(os.environ.get(max_env, str(default_max)))
    if len(content) > max_bytes:
        raise HTTPException(
            status_code=413,
            detail=f"Jelly policy: audio upload too large ({len(content)} > {max_bytes} bytes).",
        )
    ext = os.path.splitext(filename or ".wav")[1].lower() or ".wav"
    if ext not in _AUDIO_EXTS:
        raise HTTPException(
            status_code=400,
            detail=f"Jelly policy: unsupported audio extension {ext!r}.",
        )
    return ext


def validate_omnivoice_zip(zf: zipfile.ZipFile) -> None:
    """Reject zip bombs, path traversal, symlinks, and unexpected bundle members."""

    if not hardening_enabled():
        return
    infos = zf.infolist()
    max_members = int(os.environ.get("OMNIVOICE_MAX_BUNDLE_MEMBERS", "8"))
    max_total = int(os.environ.get("OMNIVOICE_MAX_BUNDLE_UNCOMPRESSED_BYTES", str(120 * 1024 * 1024)))
    max_one = int(os.environ.get("OMNIVOICE_MAX_BUNDLE_MEMBER_BYTES", str(75 * 1024 * 1024)))
    if len(infos) > max_members:
        raise HTTPException(status_code=400, detail="Invalid .omnivoice bundle: too many files.")
    total = 0
    for info in infos:
        name = info.filename.replace("\\", "/")
        if name.endswith("/"):
            raise HTTPException(status_code=400, detail="Invalid .omnivoice bundle: directories are not allowed.")
        p = PurePosixPath(name)
        if p.is_absolute() or ".." in p.parts or len(p.parts) != 1:
            raise HTTPException(status_code=400, detail="Invalid .omnivoice bundle: unsafe filename.")
        mode = (info.external_attr >> 16) & 0o170000
        if mode == 0o120000:
            raise HTTPException(status_code=400, detail="Invalid .omnivoice bundle: symlinks are not allowed.")
        total += info.file_size
        if info.file_size > max_one or total > max_total:
            raise HTTPException(status_code=413, detail="Invalid .omnivoice bundle: uncompressed data too large.")
        stem, ext = os.path.splitext(name)
        ext = ext.lower()
        if name == "metadata.json":
            if info.file_size > 1 * 1024 * 1024:
                raise HTTPException(status_code=413, detail="Invalid .omnivoice bundle: metadata too large.")
        elif stem in {"ref_audio", "locked_audio"}:
            if ext not in _AUDIO_EXTS:
                raise HTTPException(status_code=400, detail="Invalid .omnivoice bundle: unsupported audio file.")
        elif stem == "thumbnail":
            if ext not in _THUMB_EXTS:
                raise HTTPException(status_code=400, detail="Invalid .omnivoice bundle: unsupported thumbnail file.")
        else:
            raise HTTPException(status_code=400, detail=f"Invalid .omnivoice bundle: unexpected member {name!r}.")
