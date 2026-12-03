from __future__ import annotations

import re
import secrets
from collections.abc import Mapping
from urllib.parse import urlsplit

import httpx
from pydantic import ValidationError

from fraudweave_tv2.contracts import (
    EvidenceCreateRequest,
    EvidenceCreateResponse,
    GroupTrustRequest,
    GroupTrustResponse,
    HealthResponse,
    ScreeningRequest,
    ScreeningResponse,
    TransferRiskRequest,
    TransferRiskResponse,
)

_SAFE_ERROR_CODES = {
    "bad_request",
    "engine_unavailable",
    "forbidden",
    "internal_error",
    "invalid_api_key",
    "invalid_qr",
    "invalid_recipient",
    "rate_limited",
    "unknown_bank",
}
_MAX_QR_BYTES = 5 * 1024 * 1024


class ApiFailure(RuntimeError):
    def __init__(
        self,
        status_code: int | None,
        code: str,
        request_id: str,
        retry_after: int | None = None,
    ) -> None:
        self.status_code = status_code
        self.code = code
        self.request_id = request_id
        self.retry_after = retry_after
        super().__init__(f"API request failed: {code}")

    @property
    def user_message(self) -> str:
        if self.status_code == 401:
            return "Lỗi cấu hình dịch vụ. Vui lòng báo quản trị viên."
        if self.status_code == 429:
            seconds = self.retry_after or 1
            return f"Dịch vụ đang giới hạn yêu cầu. Thử lại sau {seconds} giây."
        if self.status_code == 422 and self.code == "invalid_qr":
            return "Không đọc được VietQR hợp lệ. Hãy thử ảnh khác hoặc nhập thông tin thủ công."
        if self.status_code == 422 and self.code == "unknown_bank":
            return "Ngân hàng này chưa được hỗ trợ."
        if self.status_code == 422 and self.code == "invalid_recipient":
            return "Thông tin người nhận không hợp lệ. Hãy kiểm tra lại."
        if self.status_code is not None and 400 <= self.status_code < 500:
            return "Không thể xử lý yêu cầu. Vui lòng kiểm tra dữ liệu."
        return "Không kiểm tra được lúc này; chưa có kết quả đánh giá."


class ApiClient:
    def __init__(
        self,
        base_url: str,
        api_key: str,
        *,
        timeout_seconds: float = 5.0,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        try:
            parsed = urlsplit(base_url)
            hostname = parsed.hostname
            _ = parsed.port
        except ValueError:
            raise ValueError("API_BASE_URL must be a valid HTTP(S) origin") from None
        if (
            parsed.scheme not in {"http", "https"}
            or not hostname
            or parsed.path not in {"", "/"}
            or parsed.username is not None
            or parsed.password is not None
            or parsed.query
            or parsed.fragment
        ):
            raise ValueError("API_BASE_URL must be an HTTP(S) origin without credentials or query")
        if parsed.scheme != "https" and hostname not in {"localhost", "127.0.0.1", "::1"}:
            raise ValueError("Non-local API_BASE_URL must use HTTPS")
        if not api_key or timeout_seconds <= 0:
            raise ValueError("API key and positive timeout are required")
        self._base_url = base_url.rstrip("/")
        self._api_key = api_key
        self._client = httpx.AsyncClient(
            timeout=httpx.Timeout(timeout_seconds),
            transport=transport,
        )

    async def close(self) -> None:
        await self._client.aclose()

    async def request_json(
        self,
        method: str,
        path: str,
        *,
        body: Mapping[str, object] | None = None,
        files: Mapping[str, tuple[str, bytes, str]] | None = None,
        params: Mapping[str, str] | None = None,
        authenticated: bool = True,
        timeout_seconds: float | None = None,
    ) -> dict[str, object]:
        if not path.startswith("/") or path.startswith("//") or ".." in path.split("/"):
            raise ValueError("API path must be an absolute endpoint path")
        if timeout_seconds is not None and timeout_seconds <= 0:
            raise ValueError("Request timeout must be positive")
        request_id = f"req_{secrets.token_hex(12)}"
        headers = {"X-Request-Id": request_id}
        if authenticated:
            headers["X-API-Key"] = self._api_key
        try:
            response = await self._client.request(
                method,
                f"{self._base_url}{path}",
                json=dict(body) if body is not None else None,
                files=files,
                headers=headers,
                params=params,
                timeout=(
                    httpx.Timeout(timeout_seconds)
                    if timeout_seconds is not None
                    else httpx.USE_CLIENT_DEFAULT
                ),
            )
        except (httpx.TimeoutException, httpx.RequestError):
            raise ApiFailure(None, "engine_unavailable", request_id) from None

        try:
            payload = response.json()
        except ValueError:
            raise ApiFailure(response.status_code, "invalid_response", request_id) from None
        if not isinstance(payload, dict):
            raise ApiFailure(response.status_code, "invalid_response", request_id)
        if not 200 <= response.status_code < 300:
            error = payload.get("error")
            candidate = error.get("code") if isinstance(error, dict) else None
            code = (
                candidate
                if isinstance(candidate, str) and candidate in _SAFE_ERROR_CODES
                else "request_failed"
            )
            retry_after = _parse_retry_after(response.headers.get("Retry-After"))
            raise ApiFailure(response.status_code, code, request_id, retry_after)
        return payload

    async def health(self) -> HealthResponse:
        payload = await self.request_json("GET", "/v1/health", authenticated=False)
        try:
            return HealthResponse.model_validate(payload)
        except ValidationError:
            raise ApiFailure(502, "invalid_response", "req_response_schema") from None

    async def screen(self, request: ScreeningRequest) -> ScreeningResponse:
        payload = await self.request_json(
            "POST",
            "/v1/screen",
            body=request.model_dump(exclude_none=True),
            timeout_seconds=15,
        )
        try:
            return ScreeningResponse.model_validate(payload)
        except ValidationError:
            raise ApiFailure(502, "invalid_response", "req_response_schema") from None

    async def transfer_risk(self, request: TransferRiskRequest) -> TransferRiskResponse:
        payload = await self.request_json(
            "POST", "/v1/transfer-risk", body=request.model_dump(exclude_none=True)
        )
        try:
            return TransferRiskResponse.model_validate(payload)
        except ValidationError:
            raise ApiFailure(502, "invalid_response", "req_response_schema") from None

    async def submit_evidence(self, request: EvidenceCreateRequest) -> EvidenceCreateResponse:
        payload = await self.request_json(
            "POST", "/v1/evidence", body=request.model_dump(exclude_none=True)
        )
        try:
            return EvidenceCreateResponse.model_validate(payload)
        except ValidationError:
            raise ApiFailure(502, "invalid_response", "req_response_schema") from None

    async def put_group_trust(
        self, guild_hash: str, request: GroupTrustRequest
    ) -> GroupTrustResponse:
        if not re.fullmatch(r"g_[A-Za-z0-9_-]{1,62}", guild_hash):
            raise ValueError("guild_hash must be a hashed group identifier")
        payload = await self.request_json(
            "PUT",
            f"/v1/groups/{guild_hash}/trust",
            body=request.model_dump(exclude_none=True),
        )
        try:
            return GroupTrustResponse.model_validate(payload)
        except ValidationError:
            raise ApiFailure(502, "invalid_response", "req_response_schema") from None

    async def search_registry(self, query: str = "") -> dict[str, object]:
        if len(query) > 100:
            raise ValueError("Registry query must be at most 100 characters")
        return await self.request_json(
            "GET",
            "/v1/registry/orgs",
            params={"q": query} if query else None,
        )

    async def decode_qr(self, image: bytes, content_type: str) -> dict[str, object]:
        if len(image) > _MAX_QR_BYTES:
            raise ValueError("QR image exceeds the 5 MiB limit")
        if content_type not in {"image/png", "image/jpeg"}:
            raise ValueError("QR image must be PNG or JPEG")
        filename = "qr-upload.png" if content_type == "image/png" else "qr-upload.jpg"
        return await self.request_json(
            "POST",
            "/v1/qr/decode",
            files={"image": (filename, image, content_type)},
            timeout_seconds=35,
        )


def _parse_retry_after(value: str | None) -> int | None:
    if value is None:
        return None
    try:
        seconds = int(value)
    except ValueError:
        return None
    return max(1, min(seconds, 3600))
