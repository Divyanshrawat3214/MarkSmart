"""Small, dependency-light helpers for security-sensitive input validation."""
from pathlib import PurePosixPath
from urllib.parse import urlsplit
import stat


def safe_redirect_target(target):
    """Return a safe same-origin absolute path, otherwise None."""
    if not target or not isinstance(target, str):
        return None
    if any(ord(char) < 32 for char in target) or "\\" in target:
        return None
    try:
        parsed = urlsplit(target)
    except ValueError:
        return None
    if parsed.scheme or parsed.netloc or not parsed.path.startswith("/") or parsed.path.startswith("//"):
        return None
    return target


def safe_archive_member(info):
    """Reject absolute paths, traversal, Windows drive paths and symlinks."""
    raw_name = info.filename.replace("\\", "/")
    normalized = PurePosixPath(raw_name)
    mode = (info.external_attr >> 16) & 0xFFFF
    if raw_name.startswith("/") or normalized.is_absolute() or ".." in normalized.parts:
        return False
    if not normalized.parts or ":" in normalized.parts[0] or stat.S_ISLNK(mode):
        return False
    return True


def build_public_url(public_base_url, local_path):
    """Build an email link from a configured HTTPS origin, never the request Host header."""
    if not public_base_url or not local_path or not local_path.startswith("/") or local_path.startswith("//"):
        return None
    if "\\" in local_path or any(ord(char) < 32 for char in local_path):
        return None
    if "\\" in public_base_url or any(ord(char) < 32 for char in public_base_url):
        return None
    try:
        parsed = urlsplit(public_base_url)
    except ValueError:
        return None
    if parsed.scheme != "https" or not parsed.netloc or parsed.username or parsed.password:
        return None
    if parsed.query or parsed.fragment:
        return None
    return public_base_url.rstrip("/") + local_path
