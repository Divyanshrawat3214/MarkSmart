"""Small, dependency-light helpers for security-sensitive input validation."""
from pathlib import PurePosixPath
from urllib.parse import urlsplit
import stat


def safe_redirect_target(target):
    """Return a same-origin absolute path, otherwise None."""
    if not target or not isinstance(target, str):
        return None
    if any(ord(char) < 32 or ord(char) == 127 for char in target) or "\\" in target:
        return None
    try:
        parsed = urlsplit(target)
    except ValueError:
        return None
    if parsed.scheme or parsed.netloc or not parsed.path.startswith("/"):
        return None
    if parsed.path.startswith("//") or parsed.path.startswith("/\\"):
        return None
    # Reject protocol-relative targets after common percent-encoding tricks.
    decoded_path = parsed.path
    for _ in range(2):
        from urllib.parse import unquote
        decoded_path = unquote(decoded_path)
    if decoded_path.startswith("//") or decoded_path.startswith("/\\"):
        return None
    return target


def safe_archive_member(info):
    """Reject traversal, absolute paths, symlinks and special filesystem entries."""
    raw_name = info.filename.replace("\\", "/")
    normalized = PurePosixPath(raw_name)
    mode = (info.external_attr >> 16) & 0xFFFF
    file_type = stat.S_IFMT(mode)
    if not raw_name or raw_name.startswith("/") or normalized.is_absolute():
        return False
    if any(part in ("", ".", "..") for part in raw_name.split("/")):
        return False
    if ":" in normalized.parts[0] or "\x00" in raw_name:
        return False
    if file_type not in (0, stat.S_IFREG, stat.S_IFDIR):
        return False
    if stat.S_ISLNK(mode):
        return False
    return True


def build_public_url(public_base_url, local_path):
    """Build an email link from a configured HTTPS origin, never request Host."""
    if not public_base_url or not local_path or not local_path.startswith("/") or local_path.startswith("//"):
        return None
    if "\\" in local_path or any(ord(char) < 32 or ord(char) == 127 for char in local_path):
        return None
    if "\\" in public_base_url or any(ord(char) < 32 or ord(char) == 127 for char in public_base_url):
        return None
    try:
        parsed = urlsplit(public_base_url)
        port = parsed.port
    except ValueError:
        return None
    if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
        return None
    if parsed.query or parsed.fragment or parsed.path not in ("", "/"):
        return None
    if port is not None and not (1 <= port <= 65535):
        return None
    if any(char in parsed.netloc for char in ("%", "@")):
        return None
    return public_base_url.rstrip("/") + local_path
