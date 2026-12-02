"""T-40: optional live check of the Casso account lookup. Skipped unless explicitly enabled.

Run by hand only: `FW_CASSO_LIVE_TEST=1` plus the credentials and one real BIN/account of your
own. It makes one lookup (two only if Casso answers a transient error and the provider retries
once) and asserts the status; the name, token and account are never printed.
"""

import os

import pytest

from fraudweave.common.banks import Bank
from fraudweave.safetransfer.account_lookup import CassoAccountLookup

REQUIRED = (
    "FW_CASSO_APP_ID",
    "FW_CASSO_APP_SECRET",
    "FW_CASSO_LIVE_TEST_BIN",
    "FW_CASSO_LIVE_TEST_ACCOUNT",
)

pytestmark = pytest.mark.skipif(
    os.environ.get("FW_CASSO_LIVE_TEST") != "1" or not all(os.environ.get(n) for n in REQUIRED),
    reason="live Casso test needs FW_CASSO_LIVE_TEST=1 and FW_CASSO_* credentials and test account",
)


def test_one_real_lookup_returns_ok_with_a_token() -> None:
    provider = CassoAccountLookup(
        os.environ["FW_CASSO_APP_ID"],
        os.environ["FW_CASSO_APP_SECRET"],
        base_url=os.environ.get("FW_CASSO_BASE_URL") or "https://openapi.casso.vn",
    )
    bank = Bank(
        os.environ["FW_CASSO_LIVE_TEST_BIN"], "LIVE", "Live test bank", lookup_supported=True
    )

    result = provider.lookup(bank, os.environ["FW_CASSO_LIVE_TEST_ACCOUNT"], client="live-test")

    assert result.status == "ok"
    assert result.holder_name
    assert provider._token  # noqa: SLF001 - a token was obtained (value is never shown)
