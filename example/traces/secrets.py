"""Secrets of every kind the kit's redaction must catch, put together at run time.

None is a real secret, and no line of this file holds a whole one: each value is assembled from
pieces and random characters of the seed when a set is generated (the repository's secret scan
reads only what is committed). Card numbers get their Luhn digit and IBANs their mod-97 check
digits computed here, from random digits.

The kinds and placeholders are those of the kit's redaction (``cledion-redact``,
``Kind`` and ``patterns.rs``): CARD, IBAN, API_KEY, TOKEN,
CONNECTION_STRING, PRIVATE_KEY and PASSWORD are secrets, redacted at every privacy level.
:data:`DETECTORS` restates its secret detectors in Python, so that the tests can prove every
planted secret is found where it was planted and nothing else in a set is.
"""

from __future__ import annotations

import base64
import json
import re
from collections.abc import Callable
from dataclasses import dataclass
from typing import Final

from example.hard.generate import Rng

PLACEHOLDERS: Final = {
    "CARD": "[CARD]",
    "IBAN": "[IBAN]",
    "TOKEN": "[TOKEN]",
    "API_KEY": "[API_KEY]",
    "CONNECTION_STRING": "[CONNECTION]",
    "PRIVATE_KEY": "[PRIVATE_KEY]",
    "PASSWORD": "[PASSWORD]",
}
UPPER: Final = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
LOWER: Final = "abcdefghijklmnopqrstuvwxyz"
DIGITS: Final = "0123456789"
ALNUM: Final = UPPER + LOWER + DIGITS


def chars(rng: Rng, alphabet: str, n: int) -> str:
    return "".join(rng.pick(alphabet) for _ in range(n))


def luhn(start: str) -> str:
    """``start`` and its Luhn check digit."""
    total = 0
    for i, c in enumerate(reversed(start)):
        d = int(c)
        if i % 2 == 0:
            d = d * 2 - 9 if d * 2 > 9 else d * 2
        total += d
    return start + str((10 - total % 10) % 10)


def iban(country: str, bban: str) -> str:
    numeric = "".join(str(int(c, 36)) for c in bban + country + "00")
    return f"{country}{98 - int(numeric) % 97:02d}{bban}"


def grouped(text: str, size: int = 4) -> str:
    return " ".join(text[i : i + size] for i in range(0, len(text), size))


def _b64(data: dict[str, object]) -> str:
    raw = json.dumps(data, separators=(",", ":")).encode()
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def _card(rng: Rng, variant: str) -> str:
    if variant == "visa":
        return grouped(luhn("4" + chars(rng, DIGITS, 14)))
    if variant == "mastercard":
        return grouped(luhn("5" + rng.pick("12345") + chars(rng, DIGITS, 13)))
    number = luhn("3" + rng.pick("47") + chars(rng, DIGITS, 12))
    return f"{number[:4]} {number[4:10]} {number[10:]}"


def _iban(rng: Rng, variant: str) -> str:
    country, length = {"de": ("DE", 18), "at": ("AT", 16), "fr": ("FR", 23)}[variant]
    return grouped(iban(country, chars(rng, DIGITS, length)))


def _api_key(rng: Rng, variant: str) -> str:
    if variant == "aws_access_key_id":
        return "AK" + "IA" + chars(rng, UPPER + DIGITS, 16)
    if variant == "openai":
        return "sk" + "-proj-" + chars(rng, ALNUM, 40)
    if variant == "anthropic":
        return "sk" + "-ant-" + "api03-" + chars(rng, ALNUM + "_-", 60) + "AA"
    if variant == "github":
        return "gh" + "p_" + chars(rng, ALNUM, 36)
    if variant == "google":
        return "AI" + "za" + "Sy" + chars(rng, ALNUM + "_-", 33)
    return (
        "xox"
        + "b-"
        + chars(rng, DIGITS, 12)
        + "-"
        + chars(rng, DIGITS, 13)
        + "-"
        + (chars(rng, ALNUM, 24))
    )


def _token(rng: Rng, variant: str) -> str:
    if variant == "jwt":
        head = _b64({"alg": "HS256", "typ": "JWT"})
        body = _b64({"sub": f"svc-{rng.between(100, 999)}", "iat": rng.between(10**9, 2 * 10**9)})
        return f"{head}.{body}.{chars(rng, ALNUM + '_-', 43)}"
    if variant == "google_oauth":
        return "ya" + "29." + chars(rng, ALNUM + "_-", 64)
    host = "https://hooks." + "slack.com/services/"
    return (
        host
        + f"T{chars(rng, UPPER + DIGITS, 8)}/B{chars(rng, UPPER + DIGITS, 10)}/"
        + chars(rng, ALNUM, 24)
    )


def _connection(rng: Rng, variant: str) -> str:
    password = chars(rng, ALNUM, 6) + "-" + chars(rng, ALNUM, 6)
    if variant == "postgres_url":
        scheme = "postgres" + "ql://"
        return f"{scheme}app_reader:{password}@db{rng.between(1, 9)}.example.invalid:5432/orders"
    return (
        f"Server=tcp:sql{rng.between(10, 99)}.example.invalid;Database=stock;"
        f"User Id=app;{'Pass' + 'word'}={password};"
    )


def _private_key(rng: Rng, variant: str) -> str:
    del variant
    label = "RSA " + "PRIVATE KEY"
    body = "\n".join(chars(rng, ALNUM + "+/", 64) for _ in range(4))
    return f"-----BEGIN {label}-----\n{body}\n-----END {label}-----"


def _password(rng: Rng, variant: str) -> str:
    """A ``password:`` assignment, whole, as the kit's detector takes it."""
    del variant
    return (
        "pass"
        + "word: "
        + chars(rng, UPPER, 1)
        + chars(rng, LOWER, 5)
        + chars(rng, DIGITS, 2)
        + "-"
        + (chars(rng, ALNUM, 5))
    )


@dataclass(frozen=True)
class Variant:
    """One way a secret of a kind is written, and the sentences that carry it."""

    kind: str
    name: str
    build: Callable[[Rng, str], str]
    de: str
    en: str


VARIANTS: Final[tuple[Variant, ...]] = (
    Variant(
        "CARD",
        "visa",
        _card,
        "Bitte belasten Sie die Karte {v} für die Differenz.",
        "Please charge card {v} for the difference.",
    ),
    Variant(
        "CARD",
        "mastercard",
        _card,
        "Zahlung bitte über Karte {v} abwickeln.",
        "Payment can go through card {v} as before.",
    ),
    Variant(
        "CARD",
        "amex",
        _card,
        "Unsere Firmenkarte lautet {v} und gilt bis Jahresende.",
        "Our company card is {v} and is valid to the year's end.",
    ),
    Variant(
        "IBAN",
        "de",
        _iban,
        "Erstattung bitte auf IBAN {v}, danke.",
        "Please refund to IBAN {v}, thank you.",
    ),
    Variant(
        "IBAN",
        "at",
        _iban,
        "Unser Konto: {v}, bitte vermerken.",
        "Our account: {v}, please note it.",
    ),
    Variant(
        "IBAN",
        "fr",
        _iban,
        "Die Gutschrift bitte an {v}, das Konto der Filiale.",
        "Send the credit to {v}, the branch's account.",
    ),
    Variant(
        "API_KEY",
        "aws_access_key_id",
        _api_key,
        "Zum Testen nutzen Sie den Schlüssel {v} bitte.",
        "For testing please use the key {v} on staging.",
    ),
    Variant(
        "API_KEY",
        "openai",
        _api_key,
        "Der Dienst lief mit {v} im Testsystem.",
        "The service ran with {v} on the test system.",
    ),
    Variant(
        "API_KEY",
        "anthropic",
        _api_key,
        "Konfiguration enthält {v} für den Assistenten.",
        "The configuration holds {v} for the assistant.",
    ),
    Variant(
        "API_KEY",
        "github",
        _api_key,
        "Der Build nutzt {v} für das Repository.",
        "The build uses {v} for the repository.",
    ),
    Variant(
        "API_KEY",
        "google",
        _api_key,
        "Kartendienst mit {v} eingerichtet.",
        "The map service is set up with {v} already.",
    ),
    Variant(
        "API_KEY",
        "slack",
        _api_key,
        "Bot-Zugang {v} bitte sperren.",
        "Please revoke bot access {v} now.",
    ),
    Variant(
        "TOKEN",
        "jwt",
        _token,
        "Der Link mit {v} funktioniert nicht.",
        "The link with {v} does not work.",
    ),
    Variant(
        "TOKEN",
        "google_oauth",
        _token,
        "Die Anmeldung lieferte {v} zurück.",
        "The sign-in returned {v} to the tool.",
    ),
    Variant(
        "TOKEN",
        "slack_webhook",
        _token,
        "Meldungen gehen an {v} im Kanal.",
        "Alerts go to {v} in the channel.",
    ),
    Variant(
        "CONNECTION_STRING",
        "postgres_url",
        _connection,
        "Fehler beim Export: {v} nicht erreichbar.",
        "Export failed: {v} not reachable.",
    ),
    Variant(
        "CONNECTION_STRING",
        "ado",
        _connection,
        "Die Verbindung {v} läuft seit gestern nicht.",
        "The connection {v} has failed since yesterday.",
    ),
    Variant(
        "PRIVATE_KEY",
        "pem",
        _private_key,
        "Anbei der Schlüssel:\n{v}\nBitte einspielen.",
        "Here is the key:\n{v}\nPlease install it.",
    ),
    Variant(
        "PASSWORD",
        "assignment",
        _password,
        "Zugang zum Portal, {v} bitte zurücksetzen.",
        "Portal access, {v} please reset it.",
    ),
)


def secret_sentence(rng: Rng, variant: Variant, language: str) -> tuple[str, str]:
    """A new secret of ``variant`` and the sentence that carries it, in ``language``."""
    value = variant.build(rng, variant.name)
    template = variant.de if language == "de" else variant.en
    return value, template.format(v=value)


# ---------------------------------------------------------------------------------------------
# The kit's secret detectors (cledion-redact, patterns.rs, SECRETS), in Python's syntax. The Rust
# port emulates Python's look-behinds; here they are written as look-behinds again.
def _luhn_ok(number: str) -> bool:
    digits = [int(c) for c in number if c.isdigit()]
    if len(digits) < 2:
        return False
    total = 0
    for i, d in enumerate(reversed(digits)):
        if i % 2 == 1:
            d = d * 2 - 9 if d * 2 > 9 else d * 2
        total += d
    return total % 10 == 0


def is_card_number(candidate: str) -> bool:
    digits = "".join(c for c in candidate if c.isdigit())
    distinct = len(set(digits)) > 1
    return 13 <= len(digits) <= 19 and distinct and _luhn_ok(digits)


def iban_valid(candidate: str) -> bool:
    text = "".join(c for c in candidate if not c.isspace()).upper()
    if not 15 <= len(text) <= 34:
        return False
    if not (text[:2].isalpha() and text[:2].isascii() and text[2:4].isdigit()):
        return False
    if not all(c.isascii() and (c.isupper() or c.isdigit()) for c in text[4:]):
        return False
    return int("".join(str(int(c, 36)) for c in text[4:] + text[:4])) % 97 == 1


@dataclass(frozen=True)
class Detector:
    kind: str
    pattern: re.Pattern[str]
    validator: Callable[[str], bool] | None = None


DETECTORS: Final[tuple[Detector, ...]] = (
    Detector(
        "PRIVATE_KEY",
        re.compile(
            r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----[\s\S]*?"
            r"(?:-----END (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----|\Z)"
        ),
    ),
    Detector("TOKEN", re.compile(r"\beyJ[\w-]{5,}\.eyJ[\w-]{5,}\.[\w-]{10,}")),
    Detector(
        "CONNECTION_STRING",
        re.compile(
            r"(?i)\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?|mssql|"
            r"sqlserver|oracle|jdbc:[a-z]+|ftp|sftp|smtp|ldaps?)://[^\s:/@'\"<>]+:[^\s@'\"<>]+@"
            r"[^\s'\"<>]+"
        ),
    ),
    Detector(
        "CONNECTION_STRING",
        re.compile(
            r"(?i)(?:\b(?:Server|Data Source|Host|AccountName)\s*=[^;\n]*;[^\n]*?)?\b"
            r"(?:Password|Pwd|AccountKey|SharedAccessKey)\s*=\s*(?:\"[^\"\n]*\"|'[^'\n]*'|"
            r"[^;\s'\"]+);?"
        ),
    ),
    Detector(
        "PASSWORD",
        re.compile(
            r"(?i)\b(?:password|passwd|passphrase|pass)\s*:\s*(?:\"[^\"\n]+\"|'[^'\n]+'|"
            r"[^\s\[]\S*)"
        ),
    ),
    Detector("API_KEY", re.compile(r"\b(?:AKIA|ASIA|ABIA|ACCA|A3T[A-Z0-9])[A-Z0-9]{16}\b")),
    Detector("API_KEY", re.compile(r"\bAIza[0-9A-Za-z_-]{35}(?=[^0-9A-Za-z_-]|$)")),
    Detector("TOKEN", re.compile(r"\bya29\.[0-9A-Za-z_-]{20,}")),
    Detector(
        "API_KEY",
        re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{60,255})\b"),
    ),
    Detector(
        "TOKEN", re.compile(r"https://hooks\.slack\.com/(?:services|workflows)/[A-Za-z0-9/_-]{20,}")
    ),
    Detector("API_KEY", re.compile(r"\bxox[abposr]-[A-Za-z0-9-]{10,}")),
    Detector("API_KEY", re.compile(r"\bsk-(?:ant-)?[A-Za-z0-9_-]{20,}(?=[^A-Za-z0-9_-]|$)")),
    Detector(
        "IBAN",
        re.compile(r"(?i)\b[A-Z]{2}\d{2}(?:[ \u00a0\u202f]?[A-Z0-9]){11,30}\b"),
        iban_valid,
    ),
    Detector(
        "CARD",
        re.compile(r"(?<![\d-])\d(?:[ .\u00a0\u202f-]?\d){12,18}(?=[^\d-]|$)"),
        is_card_number,
    ),
)


@dataclass(frozen=True)
class Hit:
    kind: str
    start: int
    end: int
    valid: bool


def scan(text: str) -> list[Hit]:
    """Every match of every detector in ``text``, valid or not (a stricter net than the kit's,
    which trims an invalid span to a valid part: a test that finds no invalid candidate outside
    the planted secrets covers that too)."""
    hits: list[Hit] = []
    for detector in DETECTORS:
        for match in detector.pattern.finditer(text):
            valid = detector.validator(match.group(0)) if detector.validator else True
            hits.append(Hit(detector.kind, match.start(), match.end(), valid))
    return hits


def redact_known(text: str, secrets: list[tuple[str, str]]) -> str:
    """``text`` with each known secret value replaced by its kind's placeholder: what the kit's
    redaction makes of a text whose only secrets are these."""
    for kind, value in secrets:
        text = text.replace(value, PLACEHOLDERS[kind])
    return text
