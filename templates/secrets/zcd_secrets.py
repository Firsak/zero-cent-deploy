# zcd app secrets, bundle mode: copy this file into your app and call load_zcd_secrets() first
# thing at startup, before anything reads its configuration.
#
# zcd passes every app secret in one environment variable, ZCD_SECRETS, a JSON object such as
# {"API_KEY": "...", "STRIPE_KEY": "..."}. This function sets each key as an environment variable
# of the process, replacing a value that is already set (an `ENV API_KEY=dummy` in a Dockerfile
# must not hide the secret), removes ZCD_SECRETS itself, and never prints a value. Invalid JSON
# stops the app with a message that does not contain the value. Standard library only.
# A key that is not an environment variable name zcd accepts for an app secret (upper-case
# letters, digits and '_'; not PORT, K_*, CLOUD_RUN_*, X_GOOGLE_* or ZCD_*) is skipped, and only
# its name is reported on stderr.
import json
import os
import re
import sys

_NAME = re.compile(r"[A-Z_][A-Z0-9_]*\Z")
_RESERVED = ("PORT",)
_RESERVED_PREFIXES = ("K_", "CLOUD_RUN_", "X_GOOGLE_", "ZCD_")


def _allowed(name):
    return bool(_NAME.match(name)) and name not in _RESERVED and not name.startswith(_RESERVED_PREFIXES)


def load_zcd_secrets():
    raw = os.environ.pop("ZCD_SECRETS", None)
    if raw is None:
        return
    try:
        values = json.loads(raw)
    except ValueError:
        raise SystemExit("ZCD_SECRETS is not valid JSON; run `zcd secret ls <app>`") from None
    if not isinstance(values, dict) or not all(
        isinstance(name, str) and isinstance(value, str) for name, value in values.items()
    ):
        raise SystemExit("ZCD_SECRETS is not a JSON object of strings")
    for name, value in values.items():
        if not _allowed(name):
            print(f"ZCD_SECRETS: skipped key {name!r}: not a name zcd allows", file=sys.stderr)
            continue
        os.environ[name] = value
