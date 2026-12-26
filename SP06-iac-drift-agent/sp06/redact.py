"""NFR-01: nothing secret-looking may reach reports, traces or audit logs."""
import re

_KEY = re.compile(r"(secret|password|passwd|token|api[_-]?key|access[_-]?key|credential)", re.I)
_VAL = re.compile(r"(AKIA|ASIA)[0-9A-Z]{16}")


def redact(obj):
    if isinstance(obj, dict):
        return {k: ("***REDACTED***" if _KEY.search(str(k)) and not isinstance(v, (dict, list)) else redact(v))
                for k, v in obj.items()}
    if isinstance(obj, list):
        return [redact(v) for v in obj]
    if isinstance(obj, str):
        return _VAL.sub("***REDACTED***", obj)
    return obj
