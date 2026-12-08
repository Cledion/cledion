"""The fake secrets the test app plants in its messages, built at run time.

Every secret kind of the kit's redaction comes from ``example.traces.secrets`` (assembled from
pieces and seeded random characters, so no whole secret is ever committed). Then the forms the
collector's redaction must also strip: a bearer token, Basic credentials and key-named
assignments, plain and quoted the way JSON and code write them.
"""

from __future__ import annotations

import base64
from dataclasses import dataclass
from typing import Final

from example.hard.generate import Rng
from example.traces.secrets import ALNUM, VARIANTS, chars, secret_sentence

SEED: Final = 9
STREAM: Final = "capture"
# Split so that no scanner reads a whole key name and value in this file.
PASSWORD: Final = "pass" + "word"
API_KEY: Final = "api_" + "key"
AUTHORIZATION: Final = "Authori" + "zation"


@dataclass(frozen=True)
class Planted:
    kind: str
    value: str
    sentence: str


def planted(language: str, seed: int = SEED) -> list[Planted]:
    """One secret of every variant, and of every collector form, with the sentences that carry
    them."""
    rng = Rng(seed, f"{STREAM}:{language}")
    out = []
    for variant in VARIANTS:
        value, sentence = secret_sentence(rng, variant, language)
        out.append(Planted(variant.kind, value, sentence))
    token = chars(rng, ALNUM, 24) + "." + chars(rng, ALNUM + "_-", 20)
    out.append(Planted("BEARER", token, f"{AUTHORIZATION}: " + "Bea" + "rer " + token))
    basic = base64.b64encode(f"app:{chars(rng, ALNUM, 12)}".encode()).decode()
    out.append(Planted("BASIC", basic, f"{AUTHORIZATION}: " + "Bas" + "ic " + basic))
    forms = (
        ("PASSWORD", '{{"' + PASSWORD + '":"{v}"}}'),
        ("PASSWORD", '{{"' + PASSWORD + '" : "{v}"}}'),
        ("PASSWORD", PASSWORD + ': "{v}"'),
        ("API_KEY", API_KEY + "={v}"),
        ("API_KEY", '{{"' + API_KEY + '": "{v}"}}'),
        ("API_KEY", "https://maps.example.invalid/v1/geocode?address=x&key={v}"),
    )
    for kind, form in forms:
        value = chars(rng, ALNUM, 10) + "-" + chars(rng, ALNUM, 6)
        out.append(Planted(kind, value, "Settings: " + form.format(v=value) + " end."))
    return out
