"""Local, non-secret configuration shared by CLI and Textual."""
import math
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from urllib.parse import urlsplit

import yaml

DEFAULTS = {
    "url": None,
    "username": None,
    "tenant": None,
    "domain": None,
    "auth_id": None,
    "insecure": False,
    "ca_file": None,
    "workers": 5,
    "timeout": 30,
    "retries": 3,
    "retry_backoff": 1.0,
    "mac_style": "dotted-lower",
    "search_mode": "standard",
    "view": "classic",
}
MAC_STYLES = {
    "dotted-lower", "dotted-upper", "colon-lower", "colon-upper",
    "hyphen-lower", "hyphen-upper", "compact-lower", "compact-upper", "auto",
}
TEXT_KEYS = {"url", "username", "tenant", "domain", "auth_id", "ca_file"}
TEMPLATE = """# Netbrain_Lookup configuration — edit with your local settings.
# All keys are optional. Do not store passwords or session tokens.
url: https://netbrain.example.local
# username: USERNAME
# tenant: LAB-TENANT
# domain: LAB-DOMAIN
# auth_id: LAB-AUTH
insecure: false
# ca_file: C:/Certificates/corporate-ca.pem
workers: 5
timeout: 30
retries: 3
retry_backoff: 1.0
mac_style: dotted-lower
search_mode: standard
"""


class ConfigError(ValueError):
    """Invalid configuration; messages must never echo raw file contents."""


def default_path():
    return Path.home() / ".netbrain_lookup" / "config.yaml"


def validate(data):
    if not isinstance(data, dict):
        raise ConfigError("Configuration must be a YAML mapping.")
    if any(not isinstance(k, str) or k not in DEFAULTS for k in data):
        raise ConfigError("Configuration contains unsupported keys. Passwords and tokens are not allowed.")
    out = {}
    for k, v in data.items():
        if v is None:
            continue
        if k in TEXT_KEYS:
            if not isinstance(v, str) or not v.strip() or any(c in v for c in "\r\n\x00"):
                raise ConfigError(f"{k} must be a nonempty single-line string.")
            v = v.strip()
            if k == "url":
                try:
                    u = urlsplit(v)
                    if u.scheme != "https" or not u.hostname or u.username or u.password or u.query or u.fragment:
                        raise ValueError
                except ValueError:
                    raise ConfigError("url must be HTTPS without embedded credentials, query or fragment.") from None
            if k == "ca_file":
                v = str(Path(v).expanduser())
                if not Path(v).is_absolute():
                    raise ConfigError("ca_file must be an absolute path.")
        elif k == "insecure":
            if type(v) is not bool:
                raise ConfigError("insecure must be true or false.")
        elif k in ("workers", "timeout", "retries"):
            lo, hi = {"workers": (1, 20), "timeout": (1, 86400), "retries": (0, 10)}[k]
            if type(v) is not int or not lo <= v <= hi:
                raise ConfigError(f"{k} must be an integer from {lo} to {hi}.")
        elif k == "retry_backoff":
            if type(v) not in (int, float) or not math.isfinite(v) or not 0 <= v <= 60:
                raise ConfigError("retry_backoff must be between 0 and 60.")
        elif k == "mac_style":
            if not isinstance(v, str) or v not in MAC_STYLES:
                raise ConfigError("Unsupported mac_style.")
        elif k == "view":
            if v not in ("classic", "blocks"):
                raise ConfigError("view must be classic or blocks.")
            # Legacy 1.0.3 settings remain readable; CLI no longer opens Textual.
            v = "classic"
        elif k == "search_mode":
            if not isinstance(v, str) or v not in ("fast", "standard", "deep"):
                raise ConfigError("search_mode must be fast, standard or deep.")
        out[k] = v
    if out.get("insecure") and out.get("ca_file"):
        raise ConfigError("insecure and ca_file cannot be combined.")
    return out


def load(path, *, required=False):
    path = Path(path).expanduser()
    try:
        with path.open("r", encoding="utf-8-sig") as handle:
            raw = handle.read(65537)
        if len(raw) > 65536:
            raise ConfigError("Configuration exceeds 64 KiB.")
        data = yaml.safe_load(raw)
    except FileNotFoundError:
        if required:
            raise ConfigError("Configuration file not found.") from None
        return {}
    except (OSError, UnicodeError, yaml.YAMLError):
        raise ConfigError("Unable to read configuration; check file access and YAML syntax.") from None
    return validate({} if data is None else data)


def create(path):
    path = Path(path).expanduser()
    path.parent.mkdir(parents=True, exist_ok=True)
    # Exclusive create: never overwrite an existing file.
    with path.open("x", encoding="utf-8") as handle:
        handle.write(TEMPLATE)
    return path


def save(path, data):
    path = Path(path).expanduser()
    clean = validate(data)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, name = tempfile.mkstemp(dir=path.parent, prefix=".config-", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write("# Netbrain_Lookup local settings; no passwords or session tokens.\n")
            yaml.safe_dump(clean, handle, sort_keys=False, allow_unicode=True)
        os.replace(name, path)
    finally:
        if os.path.exists(name):
            os.unlink(name)
    return path


def edit(path):
    path = Path(path).expanduser()
    if not path.exists():
        create(path)
    if os.name == "nt":
        subprocess.Popen(["notepad.exe", str(path)])
    elif sys.platform == "darwin":
        subprocess.Popen(["open", "-t", str(path)])
    else:
        subprocess.Popen(["xdg-open", str(path)])
    return path
