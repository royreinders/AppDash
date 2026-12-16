"""Single-admin authentication: scrypt password hash, HMAC-signed session cookie, login throttling."""
import base64
import hashlib
import hmac
import secrets
import threading
import time

from . import config

COOKIE = "__Host-appdash"
_fail = {}
_fail_lock = threading.Lock()
WINDOW = 15 * 60
MAX_PER_IP = 5
MAX_GLOBAL = 30


def hash_password(pw: str) -> str:
    salt = secrets.token_bytes(16)
    n, r, p = 2 ** 15, 8, 1
    h = hashlib.scrypt(pw.encode(), salt=salt, n=n, r=r, p=p, maxmem=64 * 1024 * 1024, dklen=32)
    b = lambda x: base64.urlsafe_b64encode(x).decode().rstrip("=")
    return "scrypt$%d$%d$%d$%s$%s" % (n, r, p, b(salt), b(h))


def verify_password(pw: str, stored: str) -> bool:
    try:
        _, n, r, p, salt, h = stored.split("$")
        d = lambda x: base64.urlsafe_b64decode(x + "=" * (-len(x) % 4))
        got = hashlib.scrypt(pw.encode(), salt=d(salt), n=int(n), r=int(r), p=int(p),
                             maxmem=64 * 1024 * 1024, dklen=len(d(h)))
        return hmac.compare_digest(got, d(h))
    except Exception:
        return False


def _sign(msg: str) -> str:
    return hmac.new(config.SECRET.encode(), msg.encode(), hashlib.sha256).hexdigest()


def make_session(user: str) -> str:
    exp = int(time.time()) + config.SESSION_HOURS * 3600
    # The password hash's tail is part of the signature: changing the password ends all sessions.
    msg = "%s|%d|%s" % (user, exp, secrets.token_hex(8))
    return msg + "|" + _sign(msg + config.ADMIN_HASH[-16:])


def check_session(token: str):
    if not token or not config.SECRET:
        return None
    try:
        user, exp, nonce, sig = token.split("|")
    except ValueError:
        return None
    msg = "%s|%s|%s" % (user, exp, nonce)
    if not hmac.compare_digest(sig, _sign(msg + config.ADMIN_HASH[-16:])):
        return None
    if int(exp) < time.time() or user != config.ADMIN_USER:
        return None
    return user


def throttled(ip: str) -> bool:
    now = time.time()
    with _fail_lock:
        for k in list(_fail):
            _fail[k] = [t for t in _fail[k] if now - t < WINDOW]
            if not _fail[k]:
                del _fail[k]
        total = sum(len(v) for v in _fail.values())
        return len(_fail.get(ip, [])) >= MAX_PER_IP or total >= MAX_GLOBAL


def note_failure(ip: str):
    with _fail_lock:
        _fail.setdefault(ip, []).append(time.time())


def clear_failures(ip: str):
    with _fail_lock:
        _fail.pop(ip, None)


def login(user: str, pw: str) -> bool:
    ok_user = hmac.compare_digest(user.encode(), config.ADMIN_USER.encode())
    ok_pw = verify_password(pw, config.ADMIN_HASH) if config.ADMIN_HASH else False
    return ok_user and ok_pw


if __name__ == "__main__":  # python -m appdash.auth  -> prompts for a password, prints the hash
    import getpass
    import sys
    pw = sys.stdin.readline().rstrip("\n") if not sys.stdin.isatty() else getpass.getpass("New admin password: ")
    if len(pw) < 12:
        sys.exit("Use at least 12 characters.")
    print(hash_password(pw))
