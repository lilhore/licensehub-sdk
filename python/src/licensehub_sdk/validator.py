from __future__ import annotations

import base64
import binascii
import json
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Callable, Dict, List, Mapping, Optional, Tuple, Union
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import Request, urlopen

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

_ENVELOPE_VERSION = 1
_PAYLOAD_VERSION = 1
_MAX_ENVELOPE_BYTES = 1_048_576
_MAX_KEY_RESPONSE_BYTES = 65_536


class ValidationCode(str, Enum):
    INVALID_ENVELOPE = "INVALID_ENVELOPE"
    UNSUPPORTED_ENVELOPE_VERSION = "UNSUPPORTED_ENVELOPE_VERSION"
    UNKNOWN_SIGNING_KEY = "UNKNOWN_SIGNING_KEY"
    INVALID_TRUSTED_KEY = "INVALID_TRUSTED_KEY"
    UNSUPPORTED_ALGORITHM = "UNSUPPORTED_ALGORITHM"
    INVALID_SIGNATURE = "INVALID_SIGNATURE"
    UNSUPPORTED_PAYLOAD_VERSION = "UNSUPPORTED_PAYLOAD_VERSION"
    INVALID_CLAIMS = "INVALID_CLAIMS"
    PRODUCT_MISMATCH = "PRODUCT_MISMATCH"
    NOT_YET_VALID = "NOT_YET_VALID"
    EXPIRED = "EXPIRED"
    VERSION_NOT_ALLOWED = "VERSION_NOT_ALLOWED"
    KEY_FETCH_FAILED = "KEY_FETCH_FAILED"


class LicenseValidationError(Exception):
    def __init__(self, code: ValidationCode, message: str) -> None:
        super().__init__(message)
        self.code = code


@dataclass(frozen=True)
class LicenseClaims:
    payload_version: int
    key_id: str
    license_id: str
    organization_id: str
    customer_id: str
    product_id: str
    license_type: str
    issued_at: datetime
    valid_from: datetime
    expires_at: Optional[datetime]
    max_devices: int
    features: Tuple[str, ...]
    allowed_versions: Tuple[str, ...]


class LicenseValidator:
    """Verify signed license envelopes with configured or fetched public keys."""

    def __init__(
        self,
        trusted_public_keys: Optional[Mapping[str, str]] = None,
        *,
        api_base_url: Optional[str] = None,
        timeout: float = 5.0,
        now: Optional[Callable[[], datetime]] = None,
    ) -> None:
        if (trusted_public_keys is None) == (api_base_url is None):
            raise ValueError("Provide either trusted_public_keys or api_base_url.")
        if timeout <= 0:
            raise ValueError("timeout must be positive.")
        self._now = now or (lambda: datetime.now(timezone.utc))
        self._timeout = timeout
        self._cache: Dict[str, Ed25519PublicKey] = {}
        self._trusted_public_keys = dict(trusted_public_keys or {})
        self._key_endpoint = None
        if trusted_public_keys is not None and not trusted_public_keys:
            raise ValueError("At least one trusted public key is required.")
        if api_base_url is not None:
            parsed_url = urlsplit(api_base_url)
            host = parsed_url.hostname
            local_http = parsed_url.scheme == "http" and host in (
                "localhost",
                "127.0.0.1",
                "::1",
            )
            if (
                not host
                or parsed_url.username is not None
                or parsed_url.password is not None
                or parsed_url.query
                or parsed_url.fragment
                or (parsed_url.scheme != "https" and not local_http)
            ):
                raise ValueError(
                    "Use an HTTPS LicenseHub URL, or HTTP on loopback for local testing."
                )
            self._key_endpoint = api_base_url.rstrip("/") + "/api/v1/signing-keys/current"

    @classmethod
    def from_server(
        cls,
        api_base_url: str,
        *,
        timeout: float = 5.0,
        now: Optional[Callable[[], datetime]] = None,
    ) -> LicenseValidator:
        return cls(api_base_url=api_base_url, timeout=timeout, now=now)

    @classmethod
    def from_public_keys(
        cls,
        trusted_public_keys: Mapping[str, str],
        *,
        now: Optional[Callable[[], datetime]] = None,
    ) -> LicenseValidator:
        return cls(trusted_public_keys, now=now)

    @classmethod
    def from_public_key(
        cls,
        key_id: str,
        public_key_base64: str,
        *,
        now: Optional[Callable[[], datetime]] = None,
    ) -> LicenseValidator:
        return cls({key_id: public_key_base64}, now=now)

    def validate_file(
        self,
        license_file: Union[str, Path],
        expected_product_id: str,
        expected_product_version: Optional[str] = None,
    ) -> LicenseClaims:
        with Path(license_file).open("rb") as stream:
            content = stream.read(_MAX_ENVELOPE_BYTES + 1)
        if len(content) > _MAX_ENVELOPE_BYTES:
            raise LicenseValidationError(
                ValidationCode.INVALID_ENVELOPE,
                "The license file exceeds the maximum supported size.",
            )
        return self.validate_envelope(content, expected_product_id, expected_product_version)

    def validate_envelope(
        self,
        envelope_json: Union[str, bytes],
        expected_product_id: str,
        expected_product_version: Optional[str] = None,
    ) -> LicenseClaims:
        if not expected_product_id or not expected_product_id.strip():
            raise ValueError("expected_product_id must not be blank.")
        if isinstance(envelope_json, str):
            envelope_bytes = envelope_json.encode("utf-8")
        else:
            envelope_bytes = envelope_json
        if not envelope_bytes or len(envelope_bytes) > _MAX_ENVELOPE_BYTES:
            raise LicenseValidationError(
                ValidationCode.INVALID_ENVELOPE,
                "The license envelope is empty or exceeds the maximum supported size.",
            )

        envelope = _parse_json(
            envelope_bytes,
            ValidationCode.INVALID_ENVELOPE,
            "The license envelope is not valid JSON.",
        )
        if not isinstance(envelope, dict):
            raise LicenseValidationError(
                ValidationCode.INVALID_ENVELOPE,
                "The license envelope must be a JSON object.",
            )
        version = _required_int(envelope, "envelopeVersion", ValidationCode.INVALID_ENVELOPE)
        if version != _ENVELOPE_VERSION:
            raise LicenseValidationError(
                ValidationCode.UNSUPPORTED_ENVELOPE_VERSION,
                "Unsupported license envelope version: {}.".format(version),
            )

        key_id = _required_text(envelope, "kid", ValidationCode.INVALID_ENVELOPE)
        payload_bytes = _decode_base64url(
            _required_text(envelope, "payload", ValidationCode.INVALID_ENVELOPE)
        )
        signature = _decode_base64url(
            _required_text(envelope, "signature", ValidationCode.INVALID_ENVELOPE)
        )
        public_key = self._resolve_public_key(key_id)
        try:
            public_key.verify(signature, payload_bytes)
        except (InvalidSignature, ValueError) as error:
            raise LicenseValidationError(
                ValidationCode.INVALID_SIGNATURE,
                "The license signature is invalid.",
            ) from error

        payload = _parse_json(
            payload_bytes,
            ValidationCode.INVALID_CLAIMS,
            "The signed license payload is not valid JSON.",
        )
        if not isinstance(payload, dict):
            raise LicenseValidationError(
                ValidationCode.INVALID_CLAIMS,
                "The signed license payload must be a JSON object.",
            )
        payload_version = _required_int(payload, "payloadVersion", ValidationCode.INVALID_CLAIMS)
        if payload_version != _PAYLOAD_VERSION:
            raise LicenseValidationError(
                ValidationCode.UNSUPPORTED_PAYLOAD_VERSION,
                "Unsupported license payload version: {}.".format(payload_version),
            )

        claims = _parse_claims(payload, payload_version)
        if claims.key_id != key_id:
            raise LicenseValidationError(
                ValidationCode.INVALID_CLAIMS,
                "The envelope and payload key IDs do not match.",
            )
        if claims.product_id != expected_product_id:
            raise LicenseValidationError(
                ValidationCode.PRODUCT_MISMATCH,
                "This license was issued for a different product.",
            )

        current_time = self._now()
        if current_time.tzinfo is None:
            raise ValueError("The configured clock must return a timezone-aware datetime.")
        current_time = current_time.astimezone(timezone.utc)
        if claims.valid_from > current_time:
            raise LicenseValidationError(
                ValidationCode.NOT_YET_VALID,
                "This license is not valid yet.",
            )
        if claims.expires_at is not None and current_time >= claims.expires_at:
            raise LicenseValidationError(
                ValidationCode.EXPIRED,
                "This license has expired.",
            )
        if (
            expected_product_version is not None
            and claims.allowed_versions
            and expected_product_version not in claims.allowed_versions
        ):
            raise LicenseValidationError(
                ValidationCode.VERSION_NOT_ALLOWED,
                "This product version is not allowed by the license.",
            )
        return claims

    def _resolve_public_key(self, key_id: str) -> Ed25519PublicKey:
        cached = self._cache.get(key_id)
        if cached is not None:
            return cached
        encoded_key = self._trusted_public_keys.get(key_id)
        if encoded_key is not None:
            key = _decode_public_key(encoded_key)
            self._cache[key_id] = key
            return key
        if self._key_endpoint is None:
            raise LicenseValidationError(
                ValidationCode.UNKNOWN_SIGNING_KEY,
                "No trusted public key is configured for key ID {}.".format(key_id),
            )

        request = Request(self._key_endpoint, headers={"Accept": "application/json"})
        try:
            with urlopen(request, timeout=self._timeout) as response:
                body = response.read(_MAX_KEY_RESPONSE_BYTES + 1)
        except HTTPError as error:
            raise LicenseValidationError(
                ValidationCode.KEY_FETCH_FAILED,
                "The signing-key endpoint returned HTTP {}.".format(error.code),
            ) from error
        except (URLError, OSError, TimeoutError) as error:
            raise LicenseValidationError(
                ValidationCode.KEY_FETCH_FAILED,
                "Unable to fetch the LicenseHub signing key.",
            ) from error
        if len(body) > _MAX_KEY_RESPONSE_BYTES:
            raise LicenseValidationError(
                ValidationCode.KEY_FETCH_FAILED,
                "The signing-key response exceeds the maximum supported size.",
            )

        response_json = _parse_json(
            body,
            ValidationCode.KEY_FETCH_FAILED,
            "The signing-key response is invalid.",
        )
        if not isinstance(response_json, dict):
            raise LicenseValidationError(
                ValidationCode.KEY_FETCH_FAILED,
                "The signing-key response must be a JSON object.",
            )
        algorithm = _required_text(response_json, "algorithm", ValidationCode.KEY_FETCH_FAILED)
        if algorithm != "Ed25519":
            raise LicenseValidationError(
                ValidationCode.UNSUPPORTED_ALGORITHM,
                "The LicenseHub signing-key endpoint returned an unsupported algorithm.",
            )
        current_key_id = _required_text(response_json, "keyId", ValidationCode.KEY_FETCH_FAILED)
        if current_key_id != key_id:
            raise LicenseValidationError(
                ValidationCode.UNKNOWN_SIGNING_KEY,
                "The current signing key does not match license key ID {}.".format(key_id),
            )
        public_key = _decode_public_key(
            _required_text(response_json, "publicKey", ValidationCode.KEY_FETCH_FAILED)
        )
        self._cache[key_id] = public_key
        return public_key


def _parse_claims(payload: Mapping[str, object], payload_version: int) -> LicenseClaims:
    if "expiresAt" not in payload:
        raise LicenseValidationError(
            ValidationCode.INVALID_CLAIMS,
            "Missing expiresAt value.",
        )
    expires_value = payload.get("expiresAt")
    if expires_value is not None and not isinstance(expires_value, str):
        raise LicenseValidationError(ValidationCode.INVALID_CLAIMS, "Invalid expiresAt value.")
    valid_from = _parse_datetime(
        _required_text(payload, "validFrom", ValidationCode.INVALID_CLAIMS),
        "validFrom",
    )
    expires_at = None if expires_value is None else _parse_datetime(expires_value, "expiresAt")
    if expires_at is not None and expires_at <= valid_from:
        raise LicenseValidationError(
            ValidationCode.INVALID_CLAIMS,
            "The expiresAt claim must be after validFrom.",
        )
    max_devices = _required_int(payload, "maxDevices", ValidationCode.INVALID_CLAIMS)
    if max_devices < 1:
        raise LicenseValidationError(ValidationCode.INVALID_CLAIMS, "maxDevices must be positive.")
    return LicenseClaims(
        payload_version=payload_version,
        key_id=_required_text(payload, "kid", ValidationCode.INVALID_CLAIMS),
        license_id=_required_text(payload, "licenseId", ValidationCode.INVALID_CLAIMS),
        organization_id=_required_text(payload, "organizationId", ValidationCode.INVALID_CLAIMS),
        customer_id=_required_text(payload, "customerId", ValidationCode.INVALID_CLAIMS),
        product_id=_required_text(payload, "productId", ValidationCode.INVALID_CLAIMS),
        license_type=_required_text(payload, "licenseType", ValidationCode.INVALID_CLAIMS),
        issued_at=_parse_datetime(
            _required_text(payload, "issuedAt", ValidationCode.INVALID_CLAIMS),
            "issuedAt",
        ),
        valid_from=valid_from,
        expires_at=expires_at,
        max_devices=max_devices,
        features=_required_string_list(payload, "features"),
        allowed_versions=_required_string_list(payload, "allowedVersions"),
    )


def _parse_datetime(value: str, field: str) -> datetime:
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as error:
        raise LicenseValidationError(
            ValidationCode.INVALID_CLAIMS,
            "Invalid {} timestamp.".format(field),
        ) from error
    if parsed.tzinfo is None:
        raise LicenseValidationError(
            ValidationCode.INVALID_CLAIMS,
            "Invalid {} timestamp.".format(field),
        )
    return parsed.astimezone(timezone.utc)


def _required_text(
    data: Mapping[str, object],
    field: str,
    code: ValidationCode,
) -> str:
    value = data.get(field)
    if not isinstance(value, str) or not value.strip():
        raise LicenseValidationError(code, "Missing or invalid {} value.".format(field))
    return value


def _required_int(
    data: Mapping[str, object],
    field: str,
    code: ValidationCode,
) -> int:
    value = data.get(field)
    if type(value) is not int:
        raise LicenseValidationError(code, "Missing or invalid {} value.".format(field))
    return value


def _required_string_list(data: Mapping[str, object], field: str) -> Tuple[str, ...]:
    values = data.get(field)
    if not isinstance(values, list) or any(not isinstance(value, str) for value in values):
        raise LicenseValidationError(
            ValidationCode.INVALID_CLAIMS,
            "Missing or invalid {} list.".format(field),
        )
    return tuple(values)


def _parse_json(
    data: bytes,
    code: ValidationCode,
    message: str,
) -> object:
    try:
        return json.loads(data, object_pairs_hook=_unique_object_pairs)
    except (UnicodeDecodeError, ValueError) as error:
        raise LicenseValidationError(code, message) from error


def _unique_object_pairs(pairs: List[tuple]) -> dict:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON field.")
        result[key] = value
    return result


def _decode_base64url(value: str) -> bytes:
    try:
        encoded = value.encode("ascii")
        unpadded = encoded.rstrip(b"=")
        padding_length = len(encoded) - len(unpadded)
        expected_padding = -len(unpadded) % 4
        if (
            padding_length > 2
            or b"=" in unpadded
            or len(unpadded) % 4 == 1
            or (padding_length and padding_length != expected_padding)
            or any(
                character not in b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
                for character in unpadded
            )
        ):
            raise binascii.Error("Invalid URL-safe Base64.")
        padded = unpadded + b"=" * expected_padding
        return base64.b64decode(padded, altchars=b"-_", validate=True)
    except (UnicodeEncodeError, binascii.Error, ValueError) as error:
        raise LicenseValidationError(
            ValidationCode.INVALID_ENVELOPE,
            "The envelope contains invalid URL-safe Base64 data.",
        ) from error


def _decode_public_key(encoded_key: str) -> Ed25519PublicKey:
    try:
        der_bytes = base64.b64decode(encoded_key, validate=True)
        public_key = serialization.load_der_public_key(der_bytes)
    except (binascii.Error, UnsupportedAlgorithm, ValueError, TypeError) as error:
        raise LicenseValidationError(
            ValidationCode.INVALID_TRUSTED_KEY,
            "The configured public key is not a valid X.509 Ed25519 key.",
        ) from error
    if not isinstance(public_key, Ed25519PublicKey):
        raise LicenseValidationError(
            ValidationCode.INVALID_TRUSTED_KEY,
            "The configured public key is not an Ed25519 key.",
        )
    return public_key
