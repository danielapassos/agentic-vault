"""Local checks only. Never read, print or compare verification code values."""

from __future__ import annotations

import os
import re
from pathlib import Path

from .state import Stop

# Match known credential names only. Ordinary provider credentials and unrelated
# configuration such as OTP_ENABLED are deliberately not candidates.
_FACTOR = re.compile(
    r"(?:(?:INSTAGRAM|IG|THREADS|TIKTOK|TT|META|CREATOR|OPENAI|SOCIAL|AGENT)_)?"
    r"(?:(?:TOTP|HOTP|OTP|MFA|2FA|AUTHENTICATOR)(?:_(?:TOKEN|KEY|SECRET|SEED|CODE|CODES|URI|URL|BACKUP_CODES?|RECOVERY_CODES?))?"
    r"|(?:ONE_TIME|LOGIN|VERIFICATION|RECOVERY|BACKUP|SMS|EMAIL)_CODES?|ONE_TIME_PASSWORD|AUTHENTICATOR_SETUP_KEY)"
)


def flag_names(names):
    return any(_FACTOR.fullmatch(n.upper().replace("-", "_")) for n in names)


def check_settings():
    if flag_names(os.environ):
        raise Stop(
            "A login factor appears to be configured as an environment variable. Remove it from this app before live use. No value was displayed."
        )


def private_key_file(path: Path):
    """Only allow the approved OpenAI variable in this specific file."""
    import stat

    if not path.exists() and not path.is_symlink():
        return ""
    meta = path.lstat()
    if (
        not stat.S_ISREG(meta.st_mode)
        or meta.st_uid != os.getuid()
        or meta.st_nlink != 1
        or meta.st_mode & 0o077
        or meta.st_size > 8192
    ):
        raise Stop("The local key file must be private and owned by you.")
    # Accept only one single-line key and comments. No shell or dotenv interpolation.
    key = ""
    seen = False
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        item = re.fullmatch(
            r"(?:export\s+)?OPENAI_API_KEY\s*=\s*([\x22\x27]?)([A-Za-z0-9_-]+)\1", line
        )
        if not item or seen:
            raise Stop(
                "The app’s private file may contain only OPENAI_API_KEY. No values were displayed."
            )
        key = item[2]
        seen = True
    return key
