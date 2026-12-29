"""Finds which kinds of personal data a request contains.

Only labels ever leave this file. The matched values are never returned, so
they cannot end up in a log.
"""
import base64
import gzip
import hashlib
import json
import re
from urllib.parse import parse_qsl, unquote_plus

MAX_BODY = 2_000_000
TOKEN = re.compile(r"\beyJ[\w-]{10,}\.eyJ[\w-]{10,}\.[\w-]{10,}")
# The limit matters: without it, a large percent-encoded upload takes hours.
EMAIL = re.compile(r"\b[a-z0-9._%+-]{2,64}@[a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z]{2,}\b", re.I)
IMAGE_NAME = re.compile(r"@[23]x\.(png|jpe?g|webp|gif|svg)$", re.I)  # logo@2x.png is not an address
CARD = re.compile(r"\b(?:\d[ -]?){12,18}\d\b")
PHONE = re.compile(r"(?<![\w.])[+(]?\d(?:[ ()./-]{0,2}\d){8,14}(?![\w])")
NUMBER = re.compile(r"^-?\d{1,3}\.\d{3,}$")

# Kinds recognised by the name of a field.
FIELDS = [
    ("Password", r"pass(word|wd|phrase)?|pwd|current_?password|new_?password"),
    ("Tracking ID", r"(advertising|device|machine|visitor|anonymous|distinct|tracking|installation|hardware)_?id"
                    r"|adid|gaid|idfa|idfv|android_?id|fingerprint|_ga|_gid|_fbp|_fbc|muid|cid|client_?id"),
    ("Screen and device details", r"screen_?(resolution|width|height|size)?|viewport|color_?depth|device_?memory"
                                  r"|hardware_?concurrency|device_?model|os_?version|gpu|webgl\w*|sr|vp"),
    ("Date of birth", r"dob|birth_?(day|date)|date_?of_?birth"),
]
FIELDS = [(label, re.compile(f"^(?:{names})$", re.I)) for label, names in FIELDS]
LATITUDE = re.compile(r"^(lat|latitude|geo_?lat)$", re.I)
CARD_FIELD = re.compile(r"card|^pan$|cc_?num", re.I)


def luhn(digits):
    total = 0
    for i, d in enumerate(reversed(digits)):
        n = int(d) * (2 if i % 2 else 1)
        total += n - 9 if n > 9 else n
    return total % 10 == 0


def base64_cores(raw):
    """The parts of base64 text that stay the same wherever raw starts."""
    out = []
    for shift in range(3):
        text = base64.b64encode(b"\0" * shift + raw).decode().rstrip("=")
        out.append(text[-(-shift * 8 // 6):-1])
    return [t for t in out if len(t) >= 10]


class Scanner:
    def __init__(self, personal, exact=None):
        """Both map a label to the values to look for. Those in exact only count
        as a complete field: a computer named "archlinux" is not archlinux.org."""
        self.long, self.short, self.hashed, self.encoded = [], {}, {}, []
        self.phones, self.known = {}, set()
        for label, values in personal.items():
            for value in values:
                value = str(value).strip().lower()
                if len(value) < 3:
                    continue
                digits = re.sub(r"\D", "", value)
                phone = len(digits) >= 9 and not re.search(r"[a-z@:]", value)
                forms = {value} | ({digits, "+" + digits} if phone else set())
                self.known.add(value)
                if phone:
                    # The last nine digits are the same however it is written.
                    self.phones[digits[-9:]] = label
                for form in forms:
                    # Short or common words are only trusted as a complete field.
                    if len(form) >= 9:
                        self.long.append((form, label))
                    else:
                        self.short[form] = label
                    for algorithm in (hashlib.md5, hashlib.sha1, hashlib.sha256):
                        self.hashed[algorithm(form.encode()).hexdigest()] = f"{label} (hashed)"
                if len(value) >= 9:
                    # Encoding is case sensitive, so try the form as written too.
                    self.encoded += [(core, f"{label} (encoded)") for core in base64_cores(value.encode())]
        for label, values in (exact or {}).items():
            self.short |= {str(v).strip().lower(): label for v in values if len(str(v).strip()) >= 3}
        self.hash_like = re.compile(r"(?<![0-9a-f])(?:[0-9a-f]{64}|[0-9a-f]{40}|[0-9a-f]{32})(?![0-9a-f])", re.I)

    def text(self, text):
        found = set()
        if not text:
            return found
        plain = text.lower()
        if "%" in plain or "+" in plain:
            plain += "\n" + unquote_plus(plain)
        found |= {label for value, label in self.long if value in plain}
        found |= {self.hashed[h] for h in map(str.lower, self.hash_like.findall(text)) if h in self.hashed}
        found |= {label for core, label in self.encoded if core in text}
        if TOKEN.search(text):
            found.add("Sign-in token")
        for number in PHONE.findall(plain):
            label = self.phones.get(re.sub(r"\D", "", number)[-9:])
            if label:
                found.add(label)
        if any(m not in self.known and not IMAGE_NAME.search(m) for m in EMAIL.findall(plain)):
            found.add("An email address")
        return found

    def field(self, name, value):
        value = str(value).strip()
        name = str(name).strip().replace("-", "_").replace(" ", "_")
        if not value or value.lower() in ("none", "null", "false", "undefined"):
            return set()
        found = self.text(value)
        if value.lower() in self.short:
            found.add(self.short[value.lower()])
        last = re.split(r"[.\[\]]+", name.rstrip("]"))[-1]
        found |= {label for label, pattern in FIELDS if pattern.match(last)}
        if LATITUDE.match(last) and NUMBER.match(value):
            found.add("Exact location")
        if CARD_FIELD.search(last):
            digits = re.sub(r"\D", "", value)
            if CARD.fullmatch(value) and luhn(digits):
                found.add("Payment card")
        return found

    def tree(self, node, name="", depth=0):
        found = set()
        if depth > 30:
            return found
        if isinstance(node, dict):
            for key, value in node.items():
                found |= self.tree(value, str(key), depth + 1)
        elif isinstance(node, list):
            for value in node:
                found |= self.tree(value, name, depth + 1)
        elif node is not None and not isinstance(node, bool):
            found |= self.field(name, node)
        return found

    def pairs(self, pairs):
        found = set()
        for name, value in pairs:
            found |= self.tree(self._json(value), name) if value[:1] in "{[" else self.field(name, value)
        return found

    @staticmethod
    def _json(text):
        try:
            return json.loads(text)
        except (ValueError, RecursionError):
            return text

    def body(self, raw, content_type=""):
        raw = raw[:MAX_BODY]
        if raw[:2] == b"\x1f\x8b":
            try:
                raw = gzip.decompress(raw)[:MAX_BODY]
            except (OSError, EOFError):
                pass
        text = raw.decode("utf-8", "replace")
        found = self.text(text)
        if "multipart/form-data" in content_type:
            if re.search(r'filename="[^"]+"', text):
                found.add("File upload")
            found |= self.pairs(re.findall(r'name="([^"]+)"\r?\n\r?\n(.*?)\r?\n--', text, re.S))
        elif "urlencoded" in content_type:
            found |= self.pairs(parse_qsl(text))
        else:
            # One JSON document, or one per line as many trackers send it.
            whole = self._json(text)
            for part in [whole] if not isinstance(whole, str) else map(self._json, text.splitlines()[:2000]):
                if not isinstance(part, str):
                    found |= self.tree(part)
        return found

    def headers(self, headers):
        found = set()
        for name, value in headers:
            low = name.lower()
            if low in ("authorization", "x-api-key", "x-auth-token"):
                found.add("Sign-in token")
            elif low == "cookie":
                cookies = [c.strip().partition("=")[::2] for c in value.split(";")]
                found |= self.pairs(cookies)
                if any(re.search(r"sess|token|auth|sid|login", n, re.I) for n, _ in cookies):
                    found.add("Sign-in token")
            elif low in ("referer", "origin"):
                found |= self.text(value)
            elif low not in ("host", "content-length"):
                found |= self.field(name, value)
        return found
