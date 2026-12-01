"""B2: pull the "channels" out of a message: links, phone numbers, bank accounts, VietQR.

Accounts and QR codes go through TV3's `fraudweave.common` (K01) so the `recipient_key` is the
same one SafeTransfer and the Evidence Store compute; nothing here re-implements normalisation.
Raw account numbers and phone numbers stay in local variables: the results only carry
`recipient_key`, masked displays and canonical forms that are safe to return.
"""

import re
from dataclasses import dataclass, field

from fraudweave.common.banks import Bank, UnknownBankError, load_bank_table
from fraudweave.common.contracts import Indicator, NormalizedRecipient
from fraudweave.common.normalize import (
    InvalidRecipientError,
    build_recipient,
    normalize_account_number,
)
from fraudweave.common.vietqr.parse import InvalidQrError, parse_vietqr

from fraudweave_guardian.textfold import fold, keyword_pattern

# Last labels we accept as a top-level domain. An allowlist keeps "TP.HCM" or "v.v" from being read
# as links; scam domains overwhelmingly use these.
_TLDS = (
    "com|vn|net|org|info|xyz|top|io|me|cc|co|biz|online|site|shop|app|link|club|live|store|tk|ml|"
    "ga|cf|gq|ly|gl|ink|icu|vip|asia|pro|cloud|page|dev|tech|website|space|fun|edu|gov|life|world|"
    "today|win|bet|support|services|help|cx|su|ru|cn|us|uk|sg|th|tv|ai|in|id"
)
_URL_RE = re.compile(
    rf"(?<![@\w.-])(?:(?:https?|hxxps?)://)?((?:[a-z0-9](?:[a-z0-9-]{{0,61}}[a-z0-9])?\.)+(?:{_TLDS}))"
    r"(?![a-z0-9-])(?::\d{1,5})?(?:/[^\s<>\"']*)?",
    re.IGNORECASE,
)
_DEFANG_RE = re.compile(r"\s?[\[\(\{]\s?(?:\.|dot|cham|chấm)\s?[\]\)\}]\s?", re.IGNORECASE)
_SCHEME_DEFANG_RE = re.compile(r"\bhxxp(s?)\b", re.IGNORECASE)

_MOBILE_RE = re.compile(r"(?<![\d+])(?:\+?84|0)[ .-]?([35789])(?:[ .-]?\d){8}(?!\d)")
_HOTLINE_RE = re.compile(r"(?<!\d)1[89]00[ .-]?\d{4}(?:[ .-]?\d{2})?(?!\d)")

_DIGIT_RUN_RE = re.compile(r"(?<![\d+])\d(?:[ .-]?\d){5,18}(?!\d)")
_AMOUNT_GROUPS_RE = re.compile(r"\d{1,3}(?:[.,]\d{3})+")
_CURRENCY_AFTER_RE = re.compile(
    r"\s?(?:d|đ|vnd|vnđ|k|tr|trieu|triệu|nghin|nghìn|ngan|ngàn|dong|đồng)\b", re.IGNORECASE
)
_ACCOUNT_WORDS = ("stk", "so tk", "so tai khoan", "tai khoan", "tk", "account", "acc")
_BANK_BEFORE_WINDOW = 50  # folded characters between a bank name and the account after it
_BANK_AFTER_WINDOW = 25  # "0071001234567 Vietcombank"
_KEYWORD_WINDOW = 25
_CODE_WORDS = ("otp", "ma xac thuc", "ma xac nhan", "ma pin", "pin", "code", "ma giao dich", "ma")
MIN_ACCOUNT_DIGITS_WITHOUT_WORD = 8  # a 6-7 digit number next to a bank is usually an OTP
MAX_INDICATORS = 10

# Rule layer next to the model (ScamShield s4): the action head misses short "...chuyen tien" asks.
KEYWORD_ACTIONS: dict[str, tuple[str, ...]] = {
    "transfer_money": (
        "chuyen tien",
        "chuyen khoan",
        "nop tien",
        "nap tien",
        "dat coc",
        "thanh toan",
        "dong phi",
        "nop phi",
        "gui tien",
        "ung tien",
        "chuyen gap",
        "chuyen truoc",
    ),
    "give_otp_or_credentials": (
        "doc ma",
        "doc otp",
        "cung cap ma",
        "cung cap otp",
        "gui ma",
        "gui otp",
        "gui lai ma",
        "nhap ma otp",
        "nhap otp",
        "cung cap mat khau",
        "gui mat khau",
        "nhap mat khau",
        "cung cap so the",
        "doc so the",
        "ma cvv",
    ),
    "install_app": ("cai dat ung dung", "cai app", "tai app", "tai ung dung", "file apk", "apk"),
    "send_personal_docs": ("cccd", "can cuoc", "anh giay to", "chup giay to", "sao ke"),
    "add_contact": ("ket ban zalo", "nhan rieng", "inbox", "vao nhom zalo", "vao nhom telegram"),
}


@dataclass(frozen=True, slots=True)
class Extracted:
    """Channels found in one message. Contains no raw account or phone numbers."""

    accounts: tuple[NormalizedRecipient, ...] = ()
    domains: tuple[str, ...] = ()  # lowercase host names, "www." removed
    phones: tuple[str, ...] = ()  # E.164 (+84...) for mobiles, digits for 1800/1900 hotlines
    unbanked_account: bool = False  # "STK 123456789" without a bank we can resolve
    banks_mentioned: tuple[str, ...] = field(default=())  # bank short names
    keyword_actions: frozenset[str] = frozenset()  # actions found by KEYWORD_ACTIONS

    @property
    def has_link(self) -> bool:
        return bool(self.domains)

    def indicators(self) -> list[Indicator]:
        items = [
            Indicator(
                type="account", key=a.recipient_key, display=f"{a.bank_short} {a.account_masked}"
            )
            for a in self.accounts
        ]
        items += [Indicator(type="domain", key=d, display=defang(d)) for d in self.domains]
        items += [Indicator(type="phone", key=p, display=mask_phone(p)) for p in self.phones]
        return items[:MAX_INDICATORS]


def defang(host: str) -> str:
    """`evil.com` -> `evil[.]com`, so chat clients do not turn it into a clickable link."""
    return host.replace(".", "[.]")


def mask_phone(phone: str) -> str:
    return phone if len(phone) <= 6 else phone[:-6] + "***" + phone[-3:]


def _undefang(text: str) -> str:
    return _SCHEME_DEFANG_RE.sub(r"http\1", _DEFANG_RE.sub(".", text))


def extract_domains(text: str) -> tuple[str, ...]:
    hosts: list[str] = []
    for match in _URL_RE.finditer(_undefang(text)):
        host = match.group(1).lower().rstrip(".")
        host = host.removeprefix("www.")
        if host not in hosts:
            hosts.append(host)
    return tuple(hosts)


def normalize_phone(raw: str) -> str:
    digits = re.sub(r"\D", "", raw)
    if digits.startswith("84") and len(digits) == 11:
        return "+" + digits
    if digits.startswith("0") and len(digits) == 10:
        return "+84" + digits[1:]
    return digits


def extract_phones(text: str, skip: tuple[tuple[int, int], ...] = ()) -> tuple[str, ...]:
    """Phone numbers, except those already read as an account (`skip` = their positions)."""
    found: list[str] = []
    for regex in (_MOBILE_RE, _HOTLINE_RE):
        for match in regex.finditer(text):
            if any(match.start() < end and match.end() > start for start, end in skip):
                continue
            phone = normalize_phone(match.group(0))
            if phone not in found:
                found.append(phone)
    return tuple(found)


def _bank_keys() -> list[tuple[str, Bank]]:
    table = load_bank_table()
    keys: list[tuple[str, Bank]] = []
    for bank in table.banks:
        for key in table.alias_keys(bank.bank_bin):
            if not key.isdigit():  # a BIN written in chat is noise next to account numbers
                keys.append((key, bank))
    return keys


def _bank_mentions(folded: str) -> list[tuple[int, int, Bank]]:
    mentions: list[tuple[int, int, Bank]] = []
    for key, bank in _bank_keys():
        for match in keyword_pattern(key).finditer(folded):
            mentions.append((match.start(), match.end(), bank))
    mentions.sort(key=lambda m: m[0])
    return mentions


def _looks_like_amount(text: str, start: int, end: int) -> bool:
    if _AMOUNT_GROUPS_RE.fullmatch(text[start:end]):
        return True
    return bool(_CURRENCY_AFTER_RE.match(text, end))


def _word_before(folded: str, start: int, words: tuple[str, ...], window: int) -> bool:
    text = folded[max(0, start - window) : start]
    return any(keyword_pattern(word).search(text) for word in words)


def _account_word_before(folded: str, start: int) -> bool:
    return _word_before(folded, start, _ACCOUNT_WORDS, _KEYWORD_WINDOW)


def _nearest_bank(mentions: list[tuple[int, int, Bank]], start: int, end: int) -> Bank | None:
    best: tuple[int, Bank] | None = None
    for m_start, m_end, bank in mentions:
        if m_end <= start and start - m_end <= _BANK_BEFORE_WINDOW:
            distance = start - m_end
        elif m_start >= end and m_start - end <= _BANK_AFTER_WINDOW:
            distance = m_start - end + 1  # prefer a bank written before the number
        else:
            continue
        if best is None or distance < best[0]:
            best = (distance, bank)
    return best[1] if best else None


def extract_accounts(
    text: str, hmac_key: bytes
) -> tuple[tuple[NormalizedRecipient, ...], bool, tuple[str, ...], tuple[tuple[int, int], ...]]:
    """Accounts written as "<bank> ... <number>" (or "<number> <bank>").

    A number counts only when a supported bank is written next to it; a lone number with an
    account word ("STK 123...") is reported as `unbanked_account` (we cannot build its key).
    """
    folded, index_map = fold(text)
    mentions = _bank_mentions(folded)
    banks_mentioned = tuple(dict.fromkeys(b.short_name for _, _, b in mentions))
    found: dict[str, NormalizedRecipient] = {}
    spans: list[tuple[int, int]] = []
    unbanked = False
    for match in _DIGIT_RUN_RE.finditer(folded):
        start, end = match.span()
        o_start, o_end = index_map[start], index_map[end - 1] + 1
        if _looks_like_amount(text, o_start, o_end):
            continue
        try:
            account = normalize_account_number(match.group(0))
        except InvalidRecipientError:
            continue
        has_word = _account_word_before(folded, start)
        if not has_word and (
            len(account) < MIN_ACCOUNT_DIGITS_WITHOUT_WORD
            or _word_before(folded, start, _CODE_WORDS, 20)
        ):
            continue  # "Ma OTP Vietcombank: 123456" is a code, not an account
        bank = _nearest_bank(mentions, start, end)
        if bank is None:
            if has_word:
                unbanked = True
            continue
        spans.append((o_start, o_end))
        recipient = build_recipient(bank, account, hmac_key, source="manual")
        found.setdefault(recipient.recipient_key, recipient)
    return tuple(found.values()), unbanked, banks_mentioned, tuple(spans)


def extract_qr(payloads: list[str], hmac_key: bytes) -> tuple[NormalizedRecipient, ...]:
    found: list[NormalizedRecipient] = []
    for payload in payloads:
        try:
            recipient = parse_vietqr(payload, hmac_key)
        except (InvalidQrError, UnknownBankError, InvalidRecipientError):
            continue  # an unreadable QR is not an indicator; the bot can still /check-qr it
        if all(r.recipient_key != recipient.recipient_key for r in found):
            found.append(recipient)
    return tuple(found)


_NEGATION_RE = re.compile(
    r"(?<![a-z])(?:khong|dung|chang|cam|tuyet doi khong|khong bao gio)\s+(?:\S+\s+)?$"
)


def _asked(folded: str, word: str) -> bool:
    """True if `word` appears at least once without a negation just before it ("dung doc ma")."""
    for match in keyword_pattern(word).finditer(folded):
        before = folded[max(0, match.start() - 24) : match.start()]
        if not _NEGATION_RE.search(before):
            return True
    return False


def keyword_actions(text: str) -> frozenset[str]:
    folded = fold(text)[0]
    return frozenset(
        action
        for action, words in KEYWORD_ACTIONS.items()
        if any(_asked(folded, word) for word in words)
    )


def extract(text: str, qr_payloads: list[str], hmac_key: bytes) -> Extracted:
    accounts, unbanked, banks, spans = extract_accounts(text, hmac_key)
    qr_accounts = extract_qr(qr_payloads, hmac_key)
    merged = {a.recipient_key: a for a in (*accounts, *qr_accounts)}
    return Extracted(
        accounts=tuple(merged.values()),
        domains=extract_domains(text),
        phones=extract_phones(text, spans),
        unbanked_account=unbanked,
        banks_mentioned=banks,
        keyword_actions=keyword_actions(text),
    )
