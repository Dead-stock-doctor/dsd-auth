"""Password hashes and the limit on guessing."""
import hashlib
import hmac
import secrets
import threading
import time

COST = {"n": 2**14, "r": 8, "p": 5}  # changing this makes every stored hash invalid


def _scrypt(password: str, salt: bytes) -> bytes:
    return hashlib.scrypt(password.encode(), salt=salt, dklen=32, **COST)


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    return f"{salt.hex()}.{_scrypt(password, salt).hex()}"


_NOBODY = f"{secrets.token_hex(16)}.{secrets.token_hex(32)}"


def matches(password: str, stored: str | None) -> bool:
    """Takes as long for an unknown email, so the time does not show which emails have accounts."""
    salt, _, digest = (stored or _NOBODY).partition(".")
    found = _scrypt(password, bytes.fromhex(salt))
    return hmac.compare_digest(found, bytes.fromhex(digest)) and stored is not None


class Attempts:
    """Allows `limit` tries per key and window. Kept in memory: auth is one process, and a restart clears it."""

    def __init__(self, limit: int, window_seconds: float) -> None:
        self.limit, self.window = limit, window_seconds
        self._times: dict[str, list[float]] = {}
        self._lock = threading.Lock()

    def start(self, key: str) -> bool:
        """Counts a try before it is checked, so parallel guesses cannot slip through. False: too many."""
        now = time.monotonic()
        with self._lock:
            self._times = {
                k: recent for k, times in self._times.items()
                if (recent := [t for t in times if now - t < self.window])
            }
            times = self._times.setdefault(key, [])
            if len(times) >= self.limit:
                return False
            times.append(now)
            return True

    def clear(self, key: str) -> None:
        with self._lock:
            self._times.pop(key, None)
