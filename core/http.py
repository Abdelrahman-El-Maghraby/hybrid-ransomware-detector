"""
Shared HTTP plumbing for the external layers (VirusTotal, LLM backends).

Two problems this fixes in the earlier versions:

1. **No timeouts.** A bare `requests.get(url)` waits forever if the server
   stalls, which froze a scheduled scan (and the GUI's worker thread) for good.
   Callers now always pass a timeout; `DEFAULT_TIMEOUT` is the fallback.
2. **Rate limits.** VirusTotal's free API allows 4 requests per minute and
   answers HTTP 429 beyond that. The session below retries idempotent requests
   (GET/HEAD) on 429/5xx with exponential backoff and honours `Retry-After`,
   and `RateLimiter` spaces requests out *before* they hit the quota.
   POSTs (uploads, LLM calls) are deliberately not auto-retried.

The intel service (api/intel.py) also restricts where a session may connect:
`build_session(allowed_origins=...)` returns an `AllowlistSession` that refuses
any request - redirects included - to an origin not named in the configuration.
"""

from __future__ import annotations

import os
import sys
import threading
import time
from typing import IO, Any, Callable, Dict, Iterable, Optional
from urllib.parse import urlsplit

import requests
from requests.adapters import HTTPAdapter

from engine.config import ENGINE_VERSION

USER_AGENT = f"aegis-sentinel/{ENGINE_VERSION}"     # I-B1: one name and the real version

try:  # urllib3 ships with requests
    from urllib3.util.retry import Retry
except Exception:  # pragma: no cover
    Retry = None  # type: ignore[assignment,misc]

DEFAULT_TIMEOUT = 30
RETRY_STATUSES = (429, 500, 502, 503, 504)


_DEFAULT_PORTS = {"http": 80, "https": 443}


class EgressDenied(requests.exceptions.RequestException):
    """A request to a destination outside the allowlist (nothing was sent)."""


def origin(url: str) -> str:
    """`scheme://host:port` of a URL, lower-case, with the default port filled in.
    Raises ValueError for a URL that is not plain http(s) to a host (user info in
    the URL is refused: `https://allowed@evil` must not look like `allowed`)."""
    parts = urlsplit(url.strip())
    scheme = parts.scheme.lower()
    if scheme not in _DEFAULT_PORTS or not parts.hostname or "@" in parts.netloc:
        raise ValueError(f"not an http(s) URL to a host: {url[:80]!r}")
    return f"{scheme}://{parts.hostname.lower()}:{parts.port or _DEFAULT_PORTS[scheme]}"


class AllowlistSession(requests.Session):
    """A session that only connects to the given origins. The check is in send(),
    which requests also calls for every redirect it follows."""

    def __init__(self, allowed_origins: Iterable[str]):
        super().__init__()
        self.allowed = frozenset(origin(o) for o in allowed_origins)

    def send(self, request: requests.PreparedRequest, **kwargs: Any) -> requests.Response:
        try:
            target = origin(request.url or "")
        except ValueError:
            target = ""
        if target not in self.allowed:
            raise EgressDenied(f"destination {target or 'unknown'} is not in the allowlist")
        return super().send(request, **kwargs)


def build_session(total_retries: int = 3, backoff_factor: float = 2.0,
                  statuses: Iterable[int] = RETRY_STATUSES,
                  user_agent: str = USER_AGENT,
                  allowed_origins: Optional[Iterable[str]] = None) -> requests.Session:
    """A `requests.Session` that retries GET/HEAD on 429/5xx with backoff; with
    `allowed_origins`, one that refuses every other destination."""
    session = (AllowlistSession(allowed_origins) if allowed_origins is not None
               else requests.Session())
    session.headers.update({"User-Agent": user_agent})
    if Retry is not None and total_retries > 0:
        kwargs: Dict[str, Any] = dict(total=total_retries, connect=total_retries, read=total_retries,
                      status=total_retries, backoff_factor=backoff_factor,
                      status_forcelist=tuple(statuses),
                      respect_retry_after_header=True, raise_on_status=False)
        try:
            retry = Retry(allowed_methods=frozenset({"GET", "HEAD"}), **kwargs)
        except TypeError:  # pragma: no cover - urllib3 < 1.26
            retry = Retry(method_whitelist=frozenset({"GET", "HEAD"}), **kwargs)  # type: ignore[call-arg]
        adapter = HTTPAdapter(max_retries=retry)
        session.mount("https://", adapter)
        session.mount("http://", adapter)
    return session


class RateLimiter:
    """Minimal thread-safe limiter: at most `per_minute` calls per 60 seconds.

    `per_minute <= 0` disables limiting (e.g. for a premium VirusTotal key).
    """

    def __init__(self, per_minute: float, clock: Callable[[], float] = time.monotonic,
                 sleep: Callable[[float], None] = time.sleep):
        self.interval = 60.0 / per_minute if per_minute and per_minute > 0 else 0.0
        self._clock = clock
        self._sleep = sleep
        self._next_allowed = 0.0
        self._lock = threading.Lock()

    def delay(self) -> float:
        """Seconds a call made now would wait (without reserving the slot)."""
        if self.interval <= 0:
            return 0.0
        with self._lock:
            return max(0.0, self._next_allowed - self._clock())

    def wait(self) -> float:
        """Block until the next call is allowed; returns the seconds waited."""
        if self.interval <= 0:
            return 0.0
        with self._lock:
            now = self._clock()
            delay = max(0.0, self._next_allowed - now)
            self._next_allowed = max(now, self._next_allowed) + self.interval
        if delay > 0:
            self._sleep(delay)
        return delay


class SharedRateLimiter(RateLimiter):
    """E4: one pace for every process that uses `path` (the scan workers of one
    install), so a new worker does not start with a fresh quota. The file holds
    the next allowed wall-clock time, read and written under a file lock. A value
    more than an hour ahead (a clock change or a damaged file) is not trusted. If
    the file cannot be used, this process is paced on its own, as before."""

    MAX_AHEAD = 3600.0

    def __init__(self, per_minute: float, path: str, clock: Callable[[], float] = time.time,
                 sleep: Callable[[float], None] = time.sleep):
        super().__init__(per_minute, clock, sleep)
        self.path = path

    def _shared(self, reserve: bool) -> Optional[float]:
        """Seconds a call now would wait; with `reserve` the slot is taken.
        None when the file cannot be used."""
        try:
            fd = os.open(self.path, os.O_RDWR | os.O_CREAT, 0o600)
        except OSError:
            return None
        with os.fdopen(fd, "r+b") as fh:
            try:
                _lock_file(fh)
            except OSError:
                return None
            try:
                try:
                    stored = float(fh.read(64) or 0)
                except ValueError:
                    stored = 0.0
                now = self._clock()
                start = max(now, stored) if stored <= now + self.MAX_AHEAD else now
                if reserve:
                    fh.seek(0)
                    fh.truncate()
                    fh.write(repr(start + self.interval).encode())
                    fh.flush()
                return start - now
            finally:
                _unlock_file(fh)

    def delay(self) -> float:
        if self.interval <= 0:
            return 0.0
        with self._lock:
            shared = self._shared(False)
        return super().delay() if shared is None else shared

    def wait(self) -> float:
        if self.interval <= 0:
            return 0.0
        with self._lock:
            shared = self._shared(True)
        if shared is None:
            return super().wait()
        if shared > 0:
            self._sleep(shared)
        return shared


def _lock_file(fh: IO[bytes]) -> None:
    """Block until this process holds the file's lock (held for microseconds)."""
    fh.seek(0)
    if sys.platform == "win32":
        import msvcrt
        msvcrt.locking(fh.fileno(), msvcrt.LK_LOCK, 1)
    else:
        import fcntl
        fcntl.flock(fh.fileno(), fcntl.LOCK_EX)


def _unlock_file(fh: IO[bytes]) -> None:
    fh.seek(0)
    try:
        if sys.platform == "win32":
            import msvcrt
            msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
        else:
            import fcntl
            fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
    except OSError:
        pass


def safe_json(response: Optional[requests.Response]) -> Dict[str, Any]:
    """Parse a JSON body without raising (returns {} on any problem)."""
    if response is None:
        return {}
    try:
        data = response.json()
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}
