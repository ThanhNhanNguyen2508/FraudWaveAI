from __future__ import annotations

import asyncio

import httpx
import pytest
from pydantic import ValidationError

from fraudweave_tv2.api import ApiClient, ApiFailure
from fraudweave_tv2.contracts import (
    GroupTrustRequest,
    RecipientInput,
    TransferRiskRequest,
)
from fraudweave_tv2.flows import build_user_report


def test_health_is_unauthenticated() -> None:
    async def scenario() -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            assert "X-API-Key" not in request.headers
            return httpx.Response(
                200,
                json={
                    "status": "ok",
                    "app_version": "0.1.0",
                    "policy_version": "st-policy-0.2",
                    "contract_version": "0.1",
                },
            )

        client = ApiClient(
            "http://localhost:8000",
            "unit-test-key",
            transport=httpx.MockTransport(handler),
        )
        try:
            result = await client.health()
            assert result.status == "ok"
        finally:
            await client.close()

    asyncio.run(scenario())


def test_server_error_never_becomes_a_verdict_or_echoes_body() -> None:
    async def scenario() -> None:
        sentinel = "raw-account-number-should-not-leak"

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                503,
                json={"error": {"code": "engine_unavailable", "message": sentinel}},
            )

        client = ApiClient(
            "http://localhost:8000",
            "unit-test-key",
            transport=httpx.MockTransport(handler),
        )
        transfer = TransferRiskRequest(
            recipient=RecipientInput(bank="VCB", account_no="9990000000001"),
            amount_band="lt_1m",
        )
        try:
            with pytest.raises(ApiFailure) as error:
                await client.transfer_risk(transfer)
            assert error.value.status_code == 503
            assert "không kiểm tra được" in error.value.user_message.lower()
            assert sentinel not in str(error.value)
        finally:
            await client.close()

    asyncio.run(scenario())


def test_timeout_fails_closed() -> None:
    async def scenario() -> None:
        async def handler(request: httpx.Request) -> httpx.Response:
            raise httpx.ReadTimeout("transport timed out", request=request)

        client = ApiClient(
            "http://localhost:8000",
            "unit-test-key",
            transport=httpx.MockTransport(handler),
        )
        try:
            with pytest.raises(ApiFailure) as error:
                await client.request_json("POST", "/v1/transfer-risk", body={})
            assert error.value.status_code is None
            assert "không kiểm tra được" in error.value.user_message.lower()
        finally:
            await client.close()

    asyncio.run(scenario())


def test_rate_limit_exposes_retry_after_without_retrying() -> None:
    async def scenario() -> None:
        calls = 0

        def handler(request: httpx.Request) -> httpx.Response:
            nonlocal calls
            calls += 1
            return httpx.Response(
                429,
                headers={"Retry-After": "3"},
                json={"error": {"code": "rate_limited", "message": "limited"}},
            )

        client = ApiClient(
            "http://localhost:8000",
            "unit-test-key",
            transport=httpx.MockTransport(handler),
        )
        try:
            with pytest.raises(ApiFailure) as error:
                await client.request_json("POST", "/v1/evidence", body={})
            assert error.value.retry_after == 3
            assert calls == 1
        finally:
            await client.close()

    asyncio.run(scenario())


def test_qr_upload_uses_single_in_memory_image_field() -> None:
    async def scenario() -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            body = request.content
            assert request.extensions["timeout"]["read"] == 35
            assert request.headers["Content-Length"] == str(len(body))
            assert 'name="image"; filename="qr-upload.png"' in body.decode("latin-1")
            return httpx.Response(200, json={"vietqr_payload": "synthetic-payload"})

        client = ApiClient(
            "http://localhost:8000",
            "unit-test-key",
            transport=httpx.MockTransport(handler),
        )
        try:
            response = await client.decode_qr(b"\x89PNG\r\n\x1a\n", "image/png")
            assert response["vietqr_payload"] == "synthetic-payload"
        finally:
            await client.close()

    asyncio.run(scenario())


def test_evidence_success_response_is_schema_validated() -> None:
    async def scenario() -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                201,
                json={
                    "evidence_id": "d17b3a5d-82e6-41d0-a6d7-290d8f6e5470",
                    "status": "unverified",
                    "merged": False,
                    "distinct_reporters": 1,
                },
            )

        client = ApiClient(
            "http://localhost:8000",
            "unit-test-key",
            transport=httpx.MockTransport(handler),
        )
        try:
            response = await client.submit_evidence(
                build_user_report("VCB", "9990000000001", "impersonation_role", "r_synthetic")
            )
            assert str(response.evidence_id) == "d17b3a5d-82e6-41d0-a6d7-290d8f6e5470"
            assert response.merged is False
        finally:
            await client.close()

    asyncio.run(scenario())


def test_group_trust_success_response_is_schema_validated() -> None:
    async def scenario() -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                json={
                    "guild_hash": "g_synthetic",
                    "payment_policy": "declared_accounts_only",
                    "anchors": [],
                    "declared_fund_accounts": [],
                    "updated_at": "2026-11-30T00:00:00Z",
                },
            )

        client = ApiClient(
            "http://localhost:8000",
            "unit-test-key",
            transport=httpx.MockTransport(handler),
        )
        request = GroupTrustRequest(
            anchors=[],
            declared_fund_accounts=[],
            payment_policy="declared_accounts_only",
            set_by_hash="u_synthetic",
        )
        try:
            response = await client.put_group_trust("g_synthetic", request)
            assert response.guild_hash == "g_synthetic"
            assert response.updated_at.year == 2026
        finally:
            await client.close()

    asyncio.run(scenario())


def test_rejects_non_local_plain_http_api_url() -> None:
    with pytest.raises(ValueError, match="HTTPS"):
        ApiClient("http://api.example.test", "unit-test-key")


def test_api_base_url_must_be_a_valid_origin() -> None:
    with pytest.raises(ValueError, match="origin"):
        ApiClient("https://api.example.test/v1", "unit-test-key")
    with pytest.raises(ValueError, match="valid HTTP"):
        ApiClient("https://api.example.test:not-a-port", "unit-test-key")


def test_rejects_path_traversal_in_endpoint() -> None:
    async def scenario() -> None:
        client = ApiClient("http://localhost:8000", "unit-test-key")
        try:
            with pytest.raises(ValueError, match="endpoint path"):
                await client.request_json("GET", "/v1/../secret")
        finally:
            await client.close()

    asyncio.run(scenario())


def test_recipient_qr_and_manual_fields_are_exclusive_including_empty_string() -> None:
    with pytest.raises(ValidationError):
        RecipientInput(vietqr_payload="qr", bank="", account_no="9990000000001")


def test_transfer_request_defaults_to_live_mode() -> None:
    request = TransferRiskRequest(
        recipient=RecipientInput(bank="VCB", account_no="9990000000001"),
        amount_band="1m_10m",
    )
    assert request.mode == "live"


def test_invalid_success_envelope_does_not_report_evidence_as_created() -> None:
    async def scenario() -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json={"unexpected": "shape"})

        client = ApiClient(
            "http://localhost:8000",
            "unit-test-key",
            transport=httpx.MockTransport(handler),
        )
        try:
            with pytest.raises(ApiFailure) as error:
                await client.submit_evidence(
                    build_user_report("VCB", "9990000000001", "impersonation_role", "r_synthetic")
                )
            assert error.value.status_code == 502
            assert error.value.code == "invalid_response"
        finally:
            await client.close()

    asyncio.run(scenario())


def test_qr_upload_rejects_oversized_input_before_http_request() -> None:
    async def scenario() -> None:
        client = ApiClient("http://localhost:8000", "unit-test-key")
        try:
            with pytest.raises(ValueError, match="5 MiB"):
                await client.decode_qr(b"x" * (5 * 1024 * 1024 + 1), "image/png")
        finally:
            await client.close()

    asyncio.run(scenario())


def test_422_qr_error_has_user_specific_recovery_guidance() -> None:
    from fraudweave_tv2.api import ApiFailure

    failure = ApiFailure(422, "invalid_qr", "req_safe")
    assert "ảnh khác" in failure.user_message
    assert "green" not in failure.user_message.lower()
