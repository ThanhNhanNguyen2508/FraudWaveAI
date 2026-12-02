"""T-39 (D-104(C)): bank registry v2 round-trip, QR/manual parity and key stability."""

import hashlib
import hmac

import pytest

from fraudweave.common.banks import (
    Bank,
    UnknownBankError,
    bank_by_bin,
    load_bank_table,
    resolve_bank,
)
from fraudweave.common.normalize import normalize_manual_recipient
from fraudweave.common.vietqr.encode import encode_vietqr
from fraudweave.common.vietqr.parse import parse_vietqr

ACCOUNT = "9990000000777"  # synthetic range
ABSENT_BIN = "970499"  # not in the snapshot; guarded by test_absent_bin_is_really_absent

# BIN, short name, name and aliases of the 10 MVP banks before T-39 (D-042).
ORIGINAL_TEN = {
    "970436": ("VCB", "Vietcombank", ["Vietcombank"]),
    "970415": ("ICB", "VietinBank", ["VietinBank"]),
    "970418": ("BIDV", "BIDV", []),
    "970405": ("VBA", "Agribank", ["Agribank"]),
    "970407": ("TCB", "Techcombank", ["Techcombank"]),
    "970422": ("MB", "MBBank", ["MBBank"]),
    "970416": ("ACB", "ACB", []),
    "970432": ("VPB", "VPBank", ["VPBank", "VP Bank"]),
    "970403": ("STB", "Sacombank", ["Sacombank"]),
    "970423": ("TPB", "TPBank", ["TPBank", "TienPhongBank"]),
}

ACCEPTED = [b for b in load_bank_table().all_institutions if b.decode_supported]
REJECTED = [b for b in load_bank_table().all_institutions if not b.decode_supported]


def test_absent_bin_is_really_absent() -> None:
    assert ABSENT_BIN not in {b.bank_bin for b in load_bank_table().all_institutions}


def test_original_ten_banks_keep_bin_name_and_aliases() -> None:
    table = load_bank_table()

    for bank_bin, (short_name, name, aliases) in ORIGINAL_TEN.items():
        bank = table.by_bin(bank_bin)
        assert (bank.short_name, bank.name) == (short_name, name)
        for alias in aliases:
            assert resolve_bank(alias) is bank
        assert resolve_bank(short_name) is bank


def test_original_ten_recipient_keys_use_the_same_input_as_before(hmac_key: bytes) -> None:
    # The key input is `acct:{bin}:{account}`; rebuilt here without hashing.py.
    for bank_bin, (short_name, _, _) in ORIGINAL_TEN.items():
        expected = hmac.new(hmac_key, f"acct:{bank_bin}:{ACCOUNT}".encode(), hashlib.sha256)
        recipient = normalize_manual_recipient(short_name, ACCOUNT, hmac_key)

        assert recipient.bank_bin == bank_bin
        assert recipient.recipient_key == f"rk_{expected.hexdigest()[:32]}"


@pytest.mark.parametrize("bank", ACCEPTED, ids=lambda b: b.code)
def test_accepted_bank_round_trips_and_qr_matches_manual_input(bank: Bank, hmac_key: bytes) -> None:
    payload = encode_vietqr(bank.bank_bin, ACCOUNT)

    from_qr = parse_vietqr(payload, hmac_key)
    by_bin = normalize_manual_recipient(bank.bank_bin, ACCOUNT, hmac_key)
    by_name = normalize_manual_recipient(bank.short_name, ACCOUNT, hmac_key)

    assert from_qr.bank_bin == bank.bank_bin
    assert from_qr.account_masked == by_bin.account_masked
    assert from_qr.recipient_key == by_bin.recipient_key == by_name.recipient_key
    assert from_qr.bank_short == bank.short_name


@pytest.mark.parametrize("bank", REJECTED, ids=lambda b: b.code)
def test_rejected_institution_fails_on_manual_and_qr_paths(bank: Bank, hmac_key: bytes) -> None:
    assert not (bank.transfer_supported or bank.lookup_supported)
    with pytest.raises(UnknownBankError):
        normalize_manual_recipient(bank.bank_bin, ACCOUNT, hmac_key)
    with pytest.raises(UnknownBankError):
        normalize_manual_recipient(bank.short_name, ACCOUNT, hmac_key)
    with pytest.raises(UnknownBankError):
        encode_vietqr(bank.bank_bin, ACCOUNT)
    with pytest.raises(UnknownBankError):
        parse_vietqr(_raw_payload(bank.bank_bin), hmac_key)


def test_bin_absent_from_the_snapshot_fails_on_both_paths(hmac_key: bytes) -> None:
    with pytest.raises(UnknownBankError):
        normalize_manual_recipient(ABSENT_BIN, ACCOUNT, hmac_key)
    with pytest.raises(UnknownBankError):
        bank_by_bin(ABSENT_BIN)
    with pytest.raises(UnknownBankError):
        parse_vietqr(_raw_payload(ABSENT_BIN), hmac_key)


def _raw_payload(bank_bin: str) -> str:
    # Hand-built so BINs the encoder refuses can still be put on the wire.
    from fraudweave.common.vietqr.crc import append_crc
    from fraudweave.common.vietqr.tlv import encode_tlv

    beneficiary = encode_tlv([("00", bank_bin), ("01", ACCOUNT)])
    template = encode_tlv([("00", "A000000727"), ("01", beneficiary), ("02", "QRIBFTTA")])
    body = encode_tlv([("00", "01"), ("01", "11"), ("38", template), ("53", "704"), ("58", "VN")])
    return append_crc(body)


def test_snapshot_counts_by_type_and_acceptance() -> None:
    table = load_bank_table()
    types = {}
    for bank in table.all_institutions:
        types[bank.institution_type] = types.get(bank.institution_type, 0) + 1

    assert len(table.all_institutions) == 76
    assert len(table.banks) == len(ACCEPTED) == 58
    assert types == {"bank": 51, "foreign_bank_branch": 18, "e_wallet": 5, "other": 2}
