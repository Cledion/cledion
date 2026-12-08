"""Harder generated invoices: long documents, many fields, distractors, superseded values and
absent fields, each expected value with its verbatim quote and its page.

Standard library only, and nothing outside this file: another workstream can lift it as it is.
The same seed gives the same bytes on every machine and every Python 3 version: the random
numbers come from a SplitMix64 generator written here (Python's ``random`` guarantees its
sequence across versions for ``random()`` only), and every document draws from its own stream
(``doc:<index>``), so document *i* is the same whatever the set's size.

Everything is invented from the lists in this file: company names from made-up stems, addresses
in made-up towns, no bank detail at all, no real company, person or address, no text a model
wrote at run time. English, one currency per document.

**What a document is.** An invoice of several pages, the pages joined by a form feed
(``"\\f"``), as the score kit's test-set format separates pages: a header with the supplier,
the invoice's references and the customer; item rows running over the pages with terms and
conditions between them; a totals and payment block on the last page; "Page n of N" at the foot
of each page.

**The knobs** (:class:`Knobs`; the defined levels: :data:`LEVELS`):

* ``pages`` (min, max): how long a document is. Each page holds about six item rows (the rows
  run over all pages) and three to five paragraphs of terms, about 500 to 700 tokens a page.
* ``fields``: how many fields are asked, the first of :data:`FIELDS` in order (4 to 14). The
  later fields are harder (similar amounts, dates that may be absent, numbers inside phrases).
* ``distractors``: how many lines per document state a value of a field's type that is not
  its answer: another date (order, dispatch, printing, quotation), another amount (previous
  balance, deposit, amount paid on account, a page's carried-forward sum), another reference
  (order, delivery note, customer, quotation numbers), a carrier's name, an early-payment
  discount. With two or more, the first two are always a date and an amount.
* ``superseded``: how many fields per document have a value the document itself replaces later
  (an amended total after a credit, an extended due date, an amended purchase order, a
  rescheduled delivery): the earlier value is printed where it belongs, the later one in a
  notice on a later page, and only the later one is right.
* ``absent_per_mille``: the chance (per thousand) that each asked field that may be absent
  (due date, purchase order, payment terms, delivery date, contract reference) is left out of a
  document: its right answer is "not found", and its would-be value appears nowhere.
* ``formats`` (0 to 3): how varied the printed forms are. 0: ISO dates, ``1234.50 EUR``, one
  label per field. 1: also ``12 March 2026``, ``March 12, 2026``, ``EUR 1,234.50``,
  ``€1,234.50``, and a label chosen among four per field. 2: also ``12.03.2026`` and
  ``12/03/2026`` (day first, said on page 1), ``1 234.50 EUR``, ``CHF 1'234.50``. 3: also
  ``12th Mar. 2026`` and decimal commas (``1.234,50 €``), and the forms change from line to
  line within one document.

**What it writes** (``write_set``): ``testset.jsonl`` in the score kit's test-set format 1.0.0
(one item per document; an absent field has no entry; every entry has its canonical value, its
page and its verbatim quote, the whole line it is printed on), ``documents/<id>.txt`` (pages
joined by form feeds), ``meta.jsonl`` (per document: the absent fields with their would-be
values, the distractors, the superseded values: for tests and for reading the errors, never
shown to a model) and ``manifest.json`` (seed, level, knobs, counts, hashes).

    python generate.py --level L3 --seed 20261126 --items 100 --out <folder>
"""

from __future__ import annotations

import argparse
import hashlib
import json
from collections.abc import Sequence
from dataclasses import asdict, dataclass, field
from datetime import date, timedelta
from pathlib import Path
from typing import Final, TypeVar, cast

VERSION: Final = "0.1.0"
TEST_SET_FORMAT: Final = "1.0.0"
T = TypeVar("T")

# The fields, in the order a level takes them: (name, type in the kit, may be absent).
FIELDS: Final[tuple[tuple[str, str, bool], ...]] = (
    ("invoice_number", "text", False),
    ("issue_date", "date", False),
    ("total_due", "money", False),
    ("currency", "choice", False),
    ("supplier_name", "name", False),
    ("due_date", "date", True),
    ("purchase_order", "text", True),
    ("net_amount", "money", False),
    ("vat_amount", "money", False),
    ("customer_name", "name", False),
    ("payment_terms_days", "number", True),
    ("delivery_date", "date", True),
    ("contract_reference", "text", True),
    ("vat_rate", "number", False),
)
CURRENCIES: Final = ("EUR", "USD", "GBP", "CHF")
SIGNS: Final = {"EUR": "€", "USD": "$", "GBP": "£"}
SUPERSEDABLE: Final = ("total_due", "due_date", "purchase_order", "delivery_date")


@dataclass(frozen=True)
class Knobs:
    """A level's difficulty (see the module's text)."""

    pages: tuple[int, int]
    fields: int
    distractors: int
    superseded: int
    absent_per_mille: int
    formats: int


LEVELS: Final[dict[str, Knobs]] = {
    "L0": Knobs(pages=(1, 1), fields=4, distractors=0, superseded=0, absent_per_mille=0, formats=0),
    "L1": Knobs(
        pages=(2, 2), fields=6, distractors=2, superseded=0, absent_per_mille=150, formats=1
    ),
    "L2": Knobs(
        pages=(2, 3), fields=8, distractors=4, superseded=1, absent_per_mille=250, formats=1
    ),
    "L3": Knobs(
        pages=(3, 4), fields=10, distractors=6, superseded=1, absent_per_mille=300, formats=2
    ),
    "L4": Knobs(
        pages=(4, 6), fields=12, distractors=8, superseded=2, absent_per_mille=350, formats=2
    ),
    "L5": Knobs(
        pages=(6, 8), fields=14, distractors=10, superseded=2, absent_per_mille=400, formats=3
    ),
}

# ---------------------------------------------------------------------------------------------
# Invented words. Stems chosen not to be real companies or places.
COMPANY_STEMS: Final = (
    "Vornel",
    "Qadrix",
    "Tolvane",
    "Brisketon",
    "Calvexa",
    "Durnholt",
    "Ellowmere",
    "Fenwyck",
    "Gastrell",
    "Istrava",
    "Jorvane",
    "Kelderin",
    "Marrowind",
    "Nethercoe",
    "Pellanor",
    "Quinbury",
    "Rostwell",
    "Sallowick",
    "Ulverstane",
    "Vexhollow",
    "Wendrith",
    "Yarrowdene",
    "Zelmarch",
    "Orvantis",
    "Hesketine",
    "Lumbrecht",
    "Corvasse",
    "Drennick",
)
COMPANY_KINDS: Final = (
    "Components",
    "Supplies",
    "Logistics",
    "Works",
    "Trading",
    "Systems",
    "Industrial",
    "Services",
)
LEGAL_FORMS: Final = ("Ltd", "GmbH", "SARL", "BV", "AG", "Oy", "AB", "SpA")
STREETS: Final = (
    "Lantern",
    "Copperfold",
    "Millrace",
    "Hawthorn",
    "Saltmarsh",
    "Quarry",
    "Tannery",
    "Weaver",
    "Bellcote",
    "Ropewalk",
)
STREET_KINDS: Final = ("Row", "Lane", "Way", "Yard", "Street", "Close")
TOWNS: Final = (
    "Orlenmoor",
    "Castavel",
    "Brindlecote",
    "Varnholm",
    "Quelling",
    "Tessarby",
    "Morvaine",
    "Elstrand",
    "Harrowgate Vale",
    "Druimfell",
)
ITEMS: Final = (
    "Pallet hire",
    "Cable ties, pack of 100",
    "Packing tape",
    "Storage day",
    "Label roll",
    "Courier run",
    "Shelf bracket",
    "Safety gloves",
    "Hose clamp",
    "Printer toner",
    "Floor cleaning",
    "Site visit",
    "Calibration service",
    "Spare fuse set",
    "Ladder rental",
    "Valve gasket",
    "Sensor cable",
    "Workbench mat",
    "Archive box",
    "Forklift inspection",
)
TERMS: Final = (
    "Goods remain the property of the supplier until paid in full.",
    "Claims for damage in transit must be made in writing on receipt of the goods.",
    "Returns are accepted only with the prior written agreement of the supplier.",
    "Prices are those of the price list in force on the day of the order.",
    "Services are invoiced as performed and are not subject to returns.",
    "Any query about this invoice should be raised with the accounts team without delay.",
    "Interest may be charged on late payment at the rate allowed by law.",
    "The customer is responsible for safe access to the site on the agreed day.",
    "Packaging is not returnable unless stated otherwise in the order.",
    "This invoice is issued under the general terms of sale of the supplier.",
    "Partial deliveries may be invoiced separately as they are made.",
    "Hired equipment must be returned clean and in working order.",
    "The supplier keeps a record of each delivery signed by the customer.",
    "Disputed lines do not delay payment of the lines not in dispute.",
    "Warranty claims are handled under the conditions of the manufacturer.",
    "The supplier may assign this invoice to a financing partner.",
)
LABELS: Final[dict[str, tuple[str, ...]]] = {
    "invoice_number": ("Invoice number", "Invoice No.", "Invoice #", "Document number"),
    "issue_date": ("Invoice date", "Date of issue", "Issued", "Date"),
    "due_date": ("Due date", "Payment due", "Due by", "Pay by"),
    "total_due": ("Total due", "Amount due", "Balance due", "Total payable"),
    "net_amount": ("Net amount", "Subtotal (net)", "Total excl. VAT", "Net total"),
    "vat": ("VAT", "Value added tax", "VAT charged", "Tax"),
    "purchase_order": ("Purchase order", "PO number", "Your order ref.", "Customer PO"),
    "payment_terms": ("Payment terms", "Terms", "Terms of payment", "Payment conditions"),
    "delivery_date": ("Delivery date", "Delivered on", "Date of supply", "Goods delivered"),
    "contract_reference": (
        "Contract reference",
        "Framework contract",
        "Contract no.",
        "Agreement ref.",
    ),
    "customer": ("Bill to", "Invoice to", "Customer", "Sold to"),
    "currency": ("Currency", "Invoice currency", "Amounts in", "Currency of invoice"),
}
MONTHS: Final = (
    "January",
    "February",
    "March",
    "April",
    "May",
    "June",
    "July",
    "August",
    "September",
    "October",
    "November",
    "December",
)
DATE_STYLES: Final = (("iso",), ("long", "us_long"), ("dotted", "slash"), ("ordinal",))
MONEY_STYLES: Final = (
    ("plain",),
    ("code_first", "comma", "sign"),
    ("space", "apostrophe"),
    ("decimal_comma", "decimal_comma_sign"),
)
FIRST_DAY: Final = date(2026, 1, 5)


# ---------------------------------------------------------------------------------------------
class Rng:
    """SplitMix64: the same numbers from the same seed and stream on every machine."""

    MASK: Final = (1 << 64) - 1

    def __init__(self, seed: int, stream: str) -> None:
        digest = hashlib.sha256(f"{stream}:{seed}".encode()).digest()
        self.state = int.from_bytes(digest[:8], "big")

    def u64(self) -> int:
        self.state = (self.state + 0x9E3779B97F4A7C15) & self.MASK
        z = self.state
        z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & self.MASK
        z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & self.MASK
        return z ^ (z >> 31)

    def below(self, n: int) -> int:
        return self.u64() % n

    def between(self, low: int, high: int) -> int:
        return low + self.below(high - low + 1)

    def pick(self, seq: Sequence[T]) -> T:
        return seq[self.below(len(seq))]

    def chance(self, per_mille: int) -> bool:
        return self.below(1000) < per_mille

    def shuffled(self, seq: Sequence[T]) -> list[T]:
        items = list(seq)
        for i in range(len(items) - 1, 0, -1):
            j = self.below(i + 1)
            items[i], items[j] = items[j], items[i]
        return items


# ---------------------------------------------------------------------------------------------
# Printed forms. Each returns the text a page prints; the canonical forms are the kit's.
def canon_date(day: date) -> str:
    return day.isoformat()


def ordinal(n: int) -> str:
    if 11 <= n % 100 <= 13:
        return f"{n}th"
    suffix = {1: "st", 2: "nd", 3: "rd"}.get(n % 10, "th")
    return f"{n}{suffix}"


def print_date(day: date, style: str) -> str:
    month = MONTHS[day.month - 1]
    if style == "long":
        return f"{day.day} {month} {day.year}"
    if style == "us_long":
        return f"{month} {day.day}, {day.year}"
    if style == "dotted":
        return f"{day.day:02d}.{day.month:02d}.{day.year}"
    if style == "slash":
        return f"{day.day:02d}/{day.month:02d}/{day.year}"
    if style == "ordinal":
        return f"{ordinal(day.day)} {month[:3]}. {day.year}"
    return day.isoformat()


def all_date_forms(day: date) -> list[str]:
    return sorted({print_date(day, s) for styles in DATE_STYLES for s in styles})


def canon_money(cents: int, currency: str) -> str:
    return f"{cents // 100}.{cents % 100:02d} {currency}"


def _grouped(units: int, sep: str) -> str:
    text = str(units)
    groups: list[str] = []
    while len(text) > 3:
        groups.insert(0, text[-3:])
        text = text[:-3]
    groups.insert(0, text)
    return sep.join(groups)


def print_number_amount(cents: int, style: str) -> str:
    """An amount without its currency, as an item row prints it."""
    units, rest = cents // 100, cents % 100
    if style == "plain":
        return f"{units}.{rest:02d}"
    if style == "space":
        return f"{_grouped(units, ' ')}.{rest:02d}"
    if style == "apostrophe":
        return f"{_grouped(units, chr(39))}.{rest:02d}"
    if style in ("decimal_comma", "decimal_comma_sign"):
        return f"{_grouped(units, '.')},{rest:02d}"
    return f"{_grouped(units, ',')}.{rest:02d}"


def print_money(cents: int, currency: str, style: str) -> str:
    number = print_number_amount(cents, style)
    if style == "code_first":
        return f"{currency} {number}"
    if style == "sign":
        sign = SIGNS.get(currency)
        return f"{sign}{number}" if sign else f"{currency} {number}"
    if style == "apostrophe" and currency != "CHF":
        return f"{print_number_amount(cents, 'comma')} {currency}"
    if style == "apostrophe":
        return f"CHF {number}"
    if style == "decimal_comma_sign":
        sign = SIGNS.get(currency)
        return f"{number} {sign}" if sign else f"{number} {currency}"
    return f"{number} {currency}"


# ---------------------------------------------------------------------------------------------
@dataclass
class Page:
    head: list[str] = field(default_factory=list)
    body: list[str] = field(default_factory=list)
    tail: list[str] = field(default_factory=list)


@dataclass
class Document:
    """One generated document: its id, its pages, what it expects, and its meta."""

    doc_id: str
    pages: list[str]
    expected: list[dict[str, object]]
    meta: dict[str, object]

    @property
    def text(self) -> str:
        return "\f".join(self.pages)


class _Build:
    """A document under construction: its pages, its entries and its meta."""

    def __init__(self, rng: Rng, knobs: Knobs, pages: int) -> None:
        self.rng = rng
        self.knobs = knobs
        self.pages = [Page() for _ in range(pages)]
        self.entries: list[tuple[str, str, int, str]] = []  # field, value, page, line
        self.date_style = rng.pick(
            DATE_STYLES[0]
            + (DATE_STYLES[1] if knobs.formats >= 1 else ())
            + (DATE_STYLES[2] if knobs.formats >= 2 else ())
        )
        self.money_style = rng.pick(
            MONEY_STYLES[0]
            + (MONEY_STYLES[1] if knobs.formats >= 1 else ())
            + (MONEY_STYLES[2] if knobs.formats >= 2 else ())
        )
        self.labels = {
            key: (rng.pick(options) if knobs.formats >= 1 else options[0])
            for key, options in LABELS.items()
        }

    def date_text(self, day: date) -> str:
        if self.knobs.formats >= 3:
            styles = [s for group in DATE_STYLES for s in group]
            return print_date(day, self.rng.pick(styles))
        return print_date(day, self.date_style)

    def money_text(self, cents: int, currency: str) -> str:
        if self.knobs.formats >= 3:
            styles = [s for group in MONEY_STYLES for s in group]
            return print_money(cents, currency, self.rng.pick(styles))
        return print_money(cents, currency, self.money_style)

    def row_amount(self, cents: int) -> str:
        style = self.money_style if self.knobs.formats < 3 else "comma"
        return print_number_amount(cents, style)

    def put(self, page: int, part: str, line: str, *facts: tuple[str, str]) -> None:
        getattr(self.pages[page - 1], part).append(line)
        for name, value in facts:
            self.entries.append((name, value, page, line.strip()))

    def insert(self, page: int, line: str, *facts: tuple[str, str]) -> None:
        body = self.pages[page - 1].body
        body.insert(self.rng.between(0, len(body)), line)
        for name, value in facts:
            self.entries.append((name, value, page, line.strip()))


def _company(rng: Rng, taken: set[str]) -> str:
    while True:
        name = f"{rng.pick(COMPANY_STEMS)} {rng.pick(COMPANY_KINDS)} {rng.pick(LEGAL_FORMS)}"
        if name.split()[0] not in {t.split()[0] for t in taken}:
            taken.add(name)
            return name


def _address(rng: Rng) -> list[str]:
    return [
        f"{rng.between(1, 199)} {rng.pick(STREETS)} {rng.pick(STREET_KINDS)}",
        f"{chr(65 + rng.below(26))}{chr(65 + rng.below(26))}-"
        f"{rng.between(1000, 9999)} {rng.pick(TOWNS)}",
    ]


def _reference(rng: Rng, kind: str) -> str:
    if kind == "invoice":
        return rng.pick(
            (
                f"INV-{rng.between(10000, 99999)}",
                f"2026-{rng.between(10000, 99999)}",
                f"SI/{rng.between(10000, 99999)}",
                f"IN{rng.between(100000, 999999)}",
            )
        )
    if kind == "po":
        return rng.pick(
            (
                f"PO-2026-{rng.between(1000, 9999)}",
                f"4500{rng.between(100000, 999999)}",
                f"PO{rng.between(10000, 99999)}",
            )
        )
    if kind == "contract":
        return rng.pick(
            (
                f"FC-{chr(65 + rng.below(26))}{chr(65 + rng.below(26))}-{rng.between(100, 999)}",
                f"CTR-{rng.between(1000, 9999)}",
            )
        )
    prefix = {"order": "ORD-", "delivery_note": "DN-", "customer": "C-", "quote": "Q-2026-"}[kind]
    return f"{prefix}{rng.between(10000, 99999)}"


def _key(text: str) -> str:
    """A reference as the kit compares text: folded, letters and digits only."""
    return "".join(ch for ch in text.lower() if ch.isalnum())


def generate_document(seed: int, index: int, level: str, knobs: Knobs) -> Document:
    """Document ``index`` (from 1) of a set of ``level`` drawn from ``seed``."""
    rng = Rng(seed, f"doc:{index}")
    doc_id = f"{level}-{index:04d}"
    n_pages = rng.between(*knobs.pages)
    b = _Build(rng, knobs, n_pages)
    asked = [name for name, _, _ in FIELDS[: knobs.fields]]
    may_be_absent = {name for name, _, absent in FIELDS if absent}
    absent = [
        name for name in asked if name in may_be_absent and rng.chance(knobs.absent_per_mille)
    ]

    # The facts of the invoice.
    names: set[str] = set()
    supplier, customer = _company(rng, names), _company(rng, names)
    currency = rng.pick(CURRENCIES)
    issue = FIRST_DAY + timedelta(days=rng.below(330))
    terms = rng.pick((14, 21, 30, 45, 60))
    due = issue + timedelta(days=terms)
    delivery = issue - timedelta(days=rng.between(1, 20))
    rate = rng.pick((5, 7, 10, 19, 20, 21))
    refs: dict[str, str] = {}
    used_refs: set[str] = set()
    for kind in (
        "invoice",
        "po",
        "contract",
        "order",
        "delivery_note",
        "customer",
        "quote",
        "po_new",
    ):
        while True:
            ref = _reference(rng, "po" if kind == "po_new" else kind)
            if _key(ref) not in used_refs:
                used_refs.add(_key(ref))
                refs[kind] = ref
                break
    rows: list[tuple[str, int, int]] = []  # description, quantity, unit cents
    for _ in range(max(2, 4 + 6 * (n_pages - 1) + rng.below(4))):
        rows.append((rng.pick(ITEMS), rng.between(1, 24), rng.between(250, 48000)))
    net = sum(q * u for _, q, u in rows)
    vat = (net * rate + 50) // 100
    total = net + vat
    dates_taken = {issue, due, delivery}

    # Superseded values: the earlier value printed where it belongs, the later one in a notice.
    candidates = [f for f in SUPERSEDABLE if f in asked and f not in absent]
    replaced = rng.shuffled(candidates)[: knobs.superseded]
    credit = rng.between(1000, max(1001, total // 5)) if "total_due" in replaced else 0
    new_total = total - credit
    new_due = due + timedelta(days=rng.between(7, 30)) if "due_date" in replaced else due
    new_delivery = (
        issue - timedelta(days=rng.between(21, 40)) if "delivery_date" in replaced else delivery
    )
    dates_taken |= {new_due, new_delivery}
    final = {
        "invoice_number": refs["invoice"],
        "issue_date": canon_date(issue),
        "total_due": canon_money(new_total, currency),
        "currency": currency,
        "supplier_name": supplier,
        "due_date": canon_date(new_due),
        "purchase_order": refs["po_new"] if "purchase_order" in replaced else refs["po"],
        "net_amount": canon_money(net, currency),
        "vat_amount": canon_money(vat, currency),
        "customer_name": customer,
        "payment_terms_days": str(terms),
        "delivery_date": canon_date(new_delivery),
        "contract_reference": refs["contract"],
        "vat_rate": str(rate),
    }

    def fact(name: str) -> tuple[str, str] | None:
        """The fact a line states for ``name`` when it is asked and present (else nothing)."""
        if name in asked and name not in absent:
            return name, final[name]
        return None

    def facts(*items: tuple[str, str] | None) -> list[tuple[str, str]]:
        return [one for one in items if one is not None]

    shown = {name: name not in absent and (name in asked or rng.chance(500)) for name in final}
    lab = b.labels

    # Page 1: the header.
    b.put(1, "head", supplier, *facts(fact("supplier_name")))
    for line in _address(rng):
        b.put(1, "head", line)
    b.put(1, "head", "")
    b.put(1, "head", "INVOICE")
    b.put(1, "head", f"{lab['invoice_number']}: {refs['invoice']}", *facts(fact("invoice_number")))
    b.put(1, "head", f"{lab['issue_date']}: {b.date_text(issue)}", *facts(fact("issue_date")))
    if knobs.formats >= 2:
        b.put(1, "head", "Dates on this invoice are written day first (day/month/year).")
    if shown["delivery_date"]:
        old = delivery if "delivery_date" in replaced else new_delivery
        b.put(
            1,
            "head",
            f"{lab['delivery_date']}: {b.date_text(old)}",
            *([] if "delivery_date" in replaced else facts(fact("delivery_date"))),
        )
    if shown["purchase_order"]:
        b.put(
            1,
            "head",
            f"{lab['purchase_order']}: {refs['po']}",
            *([] if "purchase_order" in replaced else facts(fact("purchase_order"))),
        )
    if shown["contract_reference"]:
        b.put(
            1,
            "head",
            f"{lab['contract_reference']}: {refs['contract']}",
            *facts(fact("contract_reference")),
        )
    b.put(1, "head", "")
    b.put(1, "head", f"{lab['customer']}: {customer}", *facts(fact("customer_name")))
    for line in _address(rng):
        b.put(1, "head", line)
    b.put(1, "head", f"{lab['currency']}: {currency}", *facts(fact("currency")))
    b.put(1, "head", "")

    # The item rows over every page, terms between them.
    row_page = [min(n_pages, 1 + i * n_pages // len(rows)) for i in range(len(rows))]
    per_page: list[list[str]] = [[] for _ in range(n_pages)]
    for i, (desc, qty, unit) in enumerate(rows):
        per_page[row_page[i] - 1].append(
            f"{i + 1:>3}  {desc:<26}{qty:>4} x {b.row_amount(unit):>11}  "
            f"{b.row_amount(qty * unit):>12}"
        )
    carried: list[tuple[int, int]] = []  # page, running sum at its end
    running = 0
    for page in range(1, n_pages + 1):
        b.put(
            page,
            "body",
            f"{'No.':>3}  {'Description':<26}{'Qty':>4}   {'Unit':>11}  {'Amount':>12}",
        )
        for line in per_page[page - 1]:
            b.put(page, "body", line)
        running += sum(q * u for (_, q, u), p in zip(rows, row_page, strict=True) if p == page)
        carried.append((page, running))
        for _ in range(rng.between(3, 5) if n_pages > 1 else 2):
            b.put(page, "body", " ".join(rng.pick(TERMS) for _ in range(rng.between(2, 4))))

    # The last page: totals and payment.
    last = n_pages
    old_total_text = b.money_text(total, currency)
    b.put(
        last,
        "tail",
        f"{lab['net_amount']}: {b.money_text(net, currency)}",
        *facts(fact("net_amount")),
    )
    b.put(
        last,
        "tail",
        f"{lab['vat']} ({rate}%): {b.money_text(vat, currency)}",
        *facts(fact("vat_amount"), fact("vat_rate")),
    )
    total_facts = facts(fact("currency")) + (
        [] if "total_due" in replaced else facts(fact("total_due"))
    )
    b.put(last, "tail", f"{lab['total_due']}: {old_total_text}", *total_facts)
    if shown["payment_terms_days"]:
        b.put(
            last,
            "tail",
            f"{lab['payment_terms']}: {terms} days net",
            *facts(fact("payment_terms_days")),
        )
    if shown["due_date"]:
        b.put(
            last,
            "tail",
            f"{lab['due_date']}: {b.date_text(due)}",
            *([] if "due_date" in replaced else facts(fact("due_date"))),
        )
    b.put(last, "tail", f"Please quote {refs['invoice']} with your payment.")

    # Notices that replace an earlier value, on a later page than the value they replace.
    superseded: list[dict[str, object]] = []
    for name in replaced:
        page = rng.between(2, n_pages) if n_pages > 1 else 1
        if name == "total_due":
            line = (
                f"Amended {lab['total_due'].lower()} after a credit of "
                f"{b.money_text(credit, currency)}: "
                f"{b.money_text(new_total, currency)}"
            )
            old_value, old_line = (
                canon_money(total, currency),
                f"{lab['total_due']}: {old_total_text}",
            )
            new_facts = facts(fact("total_due"), fact("currency"))
            page = last
        elif name == "due_date":
            line = (
                f"Payment extension agreed: the due date is now {b.date_text(new_due)} "
                f"(previously {b.date_text(due)})."
            )
            old_value, old_line = canon_date(due), f"{lab['due_date']}: "
            new_facts = facts(fact("due_date"))
        elif name == "purchase_order":
            line = f"Purchase order amended: {refs['po_new']} replaces {refs['po']} for all lines."
            old_value, old_line = refs["po"], f"{lab['purchase_order']}: {refs['po']}"
            new_facts = facts(fact("purchase_order"))
        else:
            line = (
                "Delivery rescheduled: the goods were delivered on "
                f"{b.date_text(new_delivery)} instead."
            )
            old_value, old_line = canon_date(delivery), f"{lab['delivery_date']}: "
            new_facts = facts(fact("delivery_date"))
        b.put(page, "tail", line, *new_facts)
        superseded.append(
            {
                "field": name,
                "old": old_value,
                "new": final[name],
                "page": page,
                "old_line_starts": old_line,
            }
        )

    # Distractors: values of a field's type that are not its answer.
    menu = _distractor_menu(
        rng,
        b,
        refs,
        currency,
        issue,
        dates_taken,
        carried,
        n_pages,
        {canon_money(x, currency) for x in (net, vat, total, new_total, credit)},
        terms,
        rate,
        names,
    )
    dates = [m for m in menu if m["type"] == "date"]
    amounts = [m for m in menu if m["type"] == "money"]
    chosen: list[dict[str, object]] = []
    if knobs.distractors >= 2:
        chosen = [rng.pick(dates), rng.pick(amounts)]
    rest = [m for m in rng.shuffled(menu) if m not in chosen]
    chosen += rest[: max(0, knobs.distractors - len(chosen))]
    for one in chosen:
        page = cast(int, one.pop("page")) if "page" in one else rng.between(1, n_pages)
        b.insert(page, str(one["line"]))
        one["page"] = page

    # Absent fields: their would-be values, for the tests.
    would_be = []
    for field_name in absent:
        value = final[field_name]
        if field_name.endswith("_date"):
            printed = all_date_forms(date.fromisoformat(value))
        elif field_name == "payment_terms_days":
            printed = [f"{value} days"]
        else:
            printed = [value]
        would_be.append({"field": field_name, "value": value, "printed": printed})

    texts = []
    for number, one_page in enumerate(b.pages, start=1):
        lines = (
            one_page.head
            + one_page.body
            + ([""] if one_page.tail else [])
            + one_page.tail
            + ["", f"Page {number} of {n_pages}"]
        )
        texts.append("\n".join(lines) + "\n")
    expected = [
        {"field": name, "value": value, "page": page, "quote": quote}
        for name, value, page, quote in b.entries
    ]
    expected.sort(key=lambda e: ([n for n, _, _ in FIELDS].index(str(e["field"])), int(e["page"])))  # type: ignore[call-overload]
    # The invoice's whole answer key: every field's final value, asked or not, printed or not.
    # Two documents with the same key are the same invoice, whatever their level or layout.
    facts_sha256 = hashlib.sha256(json.dumps(final, sort_keys=True).encode("utf-8")).hexdigest()
    meta = {
        "id": doc_id,
        "pages": n_pages,
        "asked": asked,
        "absent": would_be,
        "superseded": superseded,
        "distractors": chosen,
        "facts_sha256": facts_sha256,
    }
    return Document(doc_id, texts, expected, meta)


def _distractor_menu(
    rng: Rng,
    b: _Build,
    refs: dict[str, str],
    currency: str,
    issue: date,
    dates_taken: set[date],
    carried: list[tuple[int, int]],
    n_pages: int,
    amounts_taken: set[str],
    terms: int,
    rate: int,
    names: set[str],
) -> list[dict[str, object]]:
    """Every distractor this document could print, each with its type, canonical value and
    line (and its page when it belongs to one)."""
    menu: list[dict[str, object]] = []

    def a_date(low: int, high: int) -> date:
        while True:
            day = issue + timedelta(days=rng.between(low, high))
            if day not in dates_taken:
                dates_taken.add(day)
                return day

    def an_amount(low: int, high: int) -> int:
        while True:
            cents = rng.between(low, high)
            if canon_money(cents, currency) not in amounts_taken:
                amounts_taken.add(canon_money(cents, currency))
                return cents

    for kind, label, (low, high) in (
        ("order_date", "Order date", (-45, -21)),
        ("dispatch_date", "Dispatch note dated", (-30, -2)),
        ("print_date", "Printed on", (1, 6)),
        ("quote_date", "Quotation dated", (-90, -46)),
        ("price_list_date", "Price list valid from", (-200, -91)),
    ):
        day = a_date(low, high)
        menu.append(
            {
                "kind": kind,
                "type": "date",
                "value": canon_date(day),
                "line": f"{label}: {b.date_text(day)}",
            }
        )
    for kind, label in (
        ("previous_balance", "Previous balance"),
        ("paid_on_account", "Paid on account"),
        ("deposit", "Deposit received"),
        ("credit_limit", "Credit limit"),
    ):
        cents = an_amount(5000, 900000)
        menu.append(
            {
                "kind": kind,
                "type": "money",
                "value": canon_money(cents, currency),
                "line": f"{label}: {b.money_text(cents, currency)}",
            }
        )
    if n_pages > 1:
        page, cents = carried[0]
        if canon_money(cents, currency) not in amounts_taken:
            amounts_taken.add(canon_money(cents, currency))
            menu.append(
                {
                    "kind": "carried_forward",
                    "type": "money",
                    "value": canon_money(cents, currency),
                    "line": f"Carried forward to page {page + 1}: {b.money_text(cents, currency)}",
                    "page": page,
                }
            )
    for kind, label in (
        ("order_number", "Order no."),
        ("delivery_note", "Delivery note"),
        ("customer_number", "Customer no."),
        ("quote_reference", "Quotation ref."),
    ):
        ref = refs[
            {
                "order_number": "order",
                "delivery_note": "delivery_note",
                "customer_number": "customer",
                "quote_reference": "quote",
            }[kind]
        ]
        menu.append({"kind": kind, "type": "text", "value": ref, "line": f"{label}: {ref}"})
    carrier = _company(rng, names)
    menu.append(
        {"kind": "carrier", "type": "name", "value": carrier, "line": f"Carrier: {carrier}"}
    )
    days = rng.pick([d for d in (7, 8, 10, 12) if d != terms])
    pct = rng.pick([p for p in (1, 2, 3) if p != rate])
    menu.append(
        {
            "kind": "early_discount",
            "type": "number",
            "value": str(days),
            "line": (
                f"Early payment discount: {pct}% if paid within {days} days of the invoice date."
            ),
        }
    )
    return menu


# ---------------------------------------------------------------------------------------------
def test_set_header(level: str, seed: int, knobs: Knobs) -> dict[str, object]:
    fields: list[dict[str, object]] = []
    for name, kind, _ in FIELDS[: knobs.fields]:
        one: dict[str, object] = {"name": name, "type": kind}
        if kind == "choice":
            one["choices"] = list(CURRENCIES)
        fields.append(one)
    return {
        "format": "test-set",
        "version": TEST_SET_FORMAT,
        "name": f"hard-{level}-s{seed}",
        "fields": fields,
        "slices": ["level", "superseded"],
    }


def item_line(document: Document, level: str) -> dict[str, object]:
    return {
        "id": document.doc_id,
        "document": document.doc_id,
        "pages": list(range(1, len(document.pages) + 1)),
        "lang": "en",
        "text": f"documents/{document.doc_id}.txt",
        "slices": {"level": level, "superseded": f"s{len(document.meta['superseded'])}"},  # type: ignore[arg-type]
        "expected": document.expected,
    }


def generate(level: str, seed: int, items: int) -> list[Document]:
    knobs = LEVELS[level]
    return [generate_document(seed, i, level, knobs) for i in range(1, items + 1)]


def _jsonl(rows: Sequence[dict[str, object]]) -> bytes:
    return "".join(
        json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n" for row in rows
    ).encode("utf-8")


def write_set(level: str, seed: int, items: int, out: Path) -> dict[str, object]:
    """Write the test set, the documents, the meta and the manifest of a set to ``out``."""
    knobs = LEVELS[level]
    documents = generate(level, seed, items)
    (out / "documents").mkdir(parents=True, exist_ok=True)
    doc_hashes = []
    for document in documents:
        data = document.text.encode("utf-8")
        (out / "documents" / f"{document.doc_id}.txt").write_bytes(data)
        doc_hashes.append(f"{hashlib.sha256(data).hexdigest()}  {document.doc_id}\n")
    test_set = _jsonl(
        [test_set_header(level, seed, knobs), *(item_line(d, level) for d in documents)]
    )
    (out / "testset.jsonl").write_bytes(test_set)
    (out / "meta.jsonl").write_bytes(_jsonl([d.meta for d in documents]))
    manifest = {
        "generator": VERSION,
        "level": level,
        "seed": seed,
        "items": items,
        "knobs": asdict(knobs),
        "fields": [name for name, _, _ in FIELDS[: knobs.fields]],
        "testset_sha256": hashlib.sha256(test_set).hexdigest(),
        "documents_sha256": hashlib.sha256("".join(doc_hashes).encode("utf-8")).hexdigest(),
        "absent_fields": sum(len(cast("list[object]", d.meta["absent"])) for d in documents),
        "superseded_values": sum(
            len(cast("list[object]", d.meta["superseded"])) for d in documents
        ),
        "distractors": sum(len(cast("list[object]", d.meta["distractors"])) for d in documents),
        "pages": sum(len(d.pages) for d in documents),
        "characters": sum(len(d.text) for d in documents),
    }
    (out / "manifest.json").write_bytes(
        (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("utf-8")
    )
    return manifest


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Harder generated invoices in the score kit's format."
    )
    parser.add_argument("--level", choices=sorted(LEVELS), required=True)
    parser.add_argument("--seed", type=int, required=True)
    parser.add_argument("--items", type=int, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    manifest = write_set(args.level, args.seed, args.items, args.out)
    print(
        json.dumps(
            {k: manifest[k] for k in ("level", "seed", "items", "testset_sha256")}, sort_keys=True
        )
    )


if __name__ == "__main__":
    main()
