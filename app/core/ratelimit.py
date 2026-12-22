"""
Thread-safe, bounded sliding-window rate limiter for AEGIS-Recon.

Design:
- Sliding-window per client IP, protected by threading.Lock (true thread safety).
- Separate tiers for scan/enrich (expensive), write/mutate, and read endpoints.
- Bounded memory: periodic eviction of expired client windows plus LRU-style cap
  (`max_clients`) so rotating IPs cannot exhaust server memory.
- Safe proxy handling: `X-Forwarded-For` is IGNORED unless the direct peer IP is
  explicitly listed in `TRUSTED_PROXIES`, preventing trivial header-spoofing bypasses.
- Returns standard HTTP 429 with `Retry-After`, `X-RateLimit-Limit`, and
  `X-RateLimit-Remaining` headers.
"""

from __future__ import annotations

import ipaddress
import threading
import time
from collections import deque

from fastapi import HTTPException, Request, Response, status

from app.config import get_settings
from app.core.logging import get_logger

logger = get_logger(__name__)

_DEFAULT_MAX_CLIENTS = 10_000


class SlidingWindowRateLimiter:
    """Thread-safe, memory-bounded sliding-window rate limiter keyed by client IP."""

    def __init__(
        self,
        max_requests: int,
        window_seconds: int,
        *,
        max_clients: int = _DEFAULT_MAX_CLIENTS,
    ) -> None:
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self.max_clients = max_clients
        self._lock = threading.Lock()
        self._windows: dict[str, deque[float]] = {}
        self._last_cleanup = time.monotonic()

    def check_limit(
        self,
        client_ip: str,
        *,
        limit_override: int | None = None,
    ) -> tuple[bool, int, int]:
        """
        Check if the request is within rate limit.

        Returns:
            (allowed, retry_after_seconds, remaining_requests)
        """
        max_req = limit_override if limit_override is not None else self.max_requests
        now = time.monotonic()
        cutoff = now - self.window_seconds

        with self._lock:
            # Periodic global eviction of stale IP buckets
            if (
                now - self._last_cleanup >= self.window_seconds
                or len(self._windows) >= self.max_clients
            ):
                self._evict_expired(cutoff)
                self._last_cleanup = now

            window = self._windows.get(client_ip)
            if window is None:
                # Enforce hard cap even if all tracked clients are still active
                if len(self._windows) >= self.max_clients:
                    oldest_key = min(
                        self._windows,
                        key=lambda k: self._windows[k][-1] if self._windows[k] else 0.0,
                    )
                    self._windows.pop(oldest_key, None)
                window = deque()
                self._windows[client_ip] = window

            while window and window[0] < cutoff:
                window.popleft()

            if len(window) >= max_req:
                retry_after = max(1, int(self.window_seconds - (now - window[0])) + 1)
                return False, retry_after, 0

            window.append(now)
            remaining = max(0, max_req - len(window))
            return True, 0, remaining

    def is_allowed(
        self,
        client_ip: str,
        *,
        limit_override: int | None = None,
    ) -> tuple[bool, int]:
        """
        Backward-compatible rate limit check returning (allowed, retry_after_seconds).
        """
        allowed, retry_after, _ = self.check_limit(client_ip, limit_override=limit_override)
        return allowed, retry_after

    def _evict_expired(self, cutoff: float) -> None:
        """Drop client buckets with no timestamps newer than cutoff."""
        stale = [ip for ip, dq in self._windows.items() if not dq or dq[-1] < cutoff]
        for ip in stale:
            self._windows.pop(ip, None)

    def reset(self) -> None:
        """Clear all tracked client windows (useful for testing)."""
        with self._lock:
            self._windows.clear()
            self._last_cleanup = time.monotonic()

    @property
    def tracked_clients(self) -> int:
        """Number of client IP buckets currently tracked."""
        with self._lock:
            return len(self._windows)


# Global limiter instances
_scan_limiter = SlidingWindowRateLimiter(max_requests=10, window_seconds=60)
_write_limiter = SlidingWindowRateLimiter(max_requests=30, window_seconds=60)
_api_limiter = SlidingWindowRateLimiter(max_requests=120, window_seconds=60)


def reset_limiters() -> None:
    """Reset all global rate limiters (for testing)."""
    _scan_limiter.reset()
    _write_limiter.reset()
    _api_limiter.reset()


def _parse_trusted_proxies(
    raw: str,
) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    """Parse comma-separated trusted proxy IPs/CIDRs into network objects."""
    networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    for item in (raw or "").split(","):
        token = item.strip()
        if not token:
            continue
        try:
            networks.append(ipaddress.ip_network(token, strict=False))
        except ValueError:
            logger.warning("invalid_trusted_proxy_entry", entry=token)
    return networks


def _is_trusted_proxy(
    ip_str: str,
    trusted_networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network],
) -> bool:
    """Return True if ip_str belongs to one of the trusted proxy networks."""
    if not trusted_networks:
        return False
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return any(ip_obj in net for net in trusted_networks)


def _get_client_ip(request: Request) -> str:
    """
    Extract the real client IP safely.

    Only trusts `X-Forwarded-For` when the direct peer IP is listed in
    `Settings.trusted_proxies`. Walks the header right-to-left skipping
    trusted proxies and returns the first untrusted address.
    """
    peer_ip = request.client.host if request.client else "unknown"
    settings = get_settings()
    trusted_nets = _parse_trusted_proxies(settings.trusted_proxies)

    if trusted_nets and _is_trusted_proxy(peer_ip, trusted_nets):
        forwarded_for = request.headers.get("X-Forwarded-For", "")
        if forwarded_for:
            hops = [h.strip() for h in forwarded_for.split(",") if h.strip()]
            for hop in reversed(hops):
                try:
                    ipaddress.ip_address(hop)
                except ValueError:
                    # Ignore malformed entries rather than poisoning bucket key
                    continue
                if not _is_trusted_proxy(hop, trusted_nets):
                    return hop
            if hops:
                return hops[0]

    return peer_ip


def _apply_limit(
    request: Request,
    response: Response | None,
    limiter: SlidingWindowRateLimiter,
    endpoint_label: str,
    max_requests: int,
) -> None:
    """Enforce a rate limiter tier and attach standard rate-limit headers."""
    settings = get_settings()
    if not settings.rate_limit_enabled:
        return

    ip = _get_client_ip(request)
    allowed, retry_after, remaining = limiter.check_limit(ip, limit_override=max_requests)

    if response is not None:
        response.headers["X-RateLimit-Limit"] = str(max_requests)
        response.headers["X-RateLimit-Remaining"] = str(remaining)

    if not allowed:
        logger.warning(
            "rate_limit_exceeded",
            endpoint=endpoint_label,
            client_ip=ip,
            retry_after=retry_after,
            limit=max_requests,
        )
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=f"Rate limit exceeded. Retry after {retry_after} seconds.",
            headers={
                "Retry-After": str(retry_after),
                "X-RateLimit-Limit": str(max_requests),
                "X-RateLimit-Remaining": "0",
            },
        )


def limit_scan_rate(request: Request, response: Response) -> None:
    """Rate limit for expensive scan creation and enrichment endpoints."""
    settings = get_settings()
    _apply_limit(
        request,
        response,
        _scan_limiter,
        "scan",
        settings.rate_limit_scan_per_minute,
    )


def limit_write_rate(request: Request, response: Response) -> None:
    """Rate limit for mutation endpoints (assets, triage, evidence, remediation)."""
    settings = get_settings()
    _apply_limit(
        request,
        response,
        _write_limiter,
        "write",
        settings.rate_limit_write_per_minute,
    )


def limit_api_rate(request: Request, response: Response) -> None:
    """Rate limit for general read endpoints."""
    settings = get_settings()
    _apply_limit(
        request,
        response,
        _api_limiter,
        "api",
        settings.rate_limit_read_per_minute,
    )
