"""Find CVEs and indicators of compromise with rules. An LLM would be slower and less exact."""

import ipaddress
import re

_HASH = re.compile(r"\b(?:[a-fA-F0-9]{64}|[a-fA-F0-9]{40}|[a-fA-F0-9]{32})\b")
_CVE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
_IP = re.compile(r"(?<![\w.])\d{1,3}(?:(?:\[\.\]|\(\.\)|\.)\d{1,3}){3}(?![\w.]*\d)")
_URL = re.compile(r"\bhxxps?(?:://|\[:\]//)[^\s\"'<>|)`\u201c\u201d]+", re.IGNORECASE)
# Only masked domains such as evil[.]com. Plain ones are mostly links and file names.
_DOMAIN = re.compile(
    r"(?<![\w.@/-])(?:[\w-]+(?:\[\.\]|\(\.\)|\.))*[\w-]+(?:\[\.\]|\(\.\))[a-zA-Z]{2,}\b"
)


def _unmask(text: str) -> str:
    text = re.sub(r"\[\.\]|\(\.\)", ".", text).replace("[:]", ":")
    return re.sub(r"^hxxp", "http", text, flags=re.IGNORECASE)


def find_indicators(text: str) -> list[dict]:
    """Return [{"kind", "value"}], with masked values such as 1[.]2 restored."""
    text = re.sub(r"\\([\[\]()])", r"\1", text)  # Markdown writes [ as \[
    found = [("cve", m.group().upper()) for m in _CVE.finditer(text)]
    found += [("hash", m.group().lower()) for m in _HASH.finditer(text)]
    found += [("url", _unmask(m.group()).rstrip(".,;")) for m in _URL.finditer(text)]
    found += [("domain", _unmask(m.group()).lower()) for m in _DOMAIN.finditer(text)]
    for match in _IP.finditer(text):
        value = _unmask(match.group())
        masked = value != match.group()
        try:
            # Unmasked numbers are often versions or private addresses, so keep public ones only.
            if masked or ipaddress.ip_address(value).is_global:
                ipaddress.ip_address(value)
                found.append(("ip", value))
        except ValueError:
            continue
    return [{"kind": k, "value": v} for k, v in dict.fromkeys(found)]
