import base64
import json
import threading
import unittest
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from licensehub_sdk import LicenseValidationError, LicenseValidator, ValidationCode


KEY_ID = "test-key"
NOW = datetime(2030, 1, 15, 12, 0, tzinfo=timezone.utc)


class LicenseValidatorTests(unittest.TestCase):
    def setUp(self):
        self.private_key = Ed25519PrivateKey.generate()
        public_bytes = self.private_key.public_key().public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        self.public_key = base64.b64encode(public_bytes).decode("ascii")
        self.validator = LicenseValidator.from_public_key(
            KEY_ID,
            self.public_key,
            now=lambda: NOW,
        )

    def test_validates_signed_license_and_returns_claims(self):
        claims = self.validator.validate_envelope(
            self._signed_envelope(self._claims()),
            "product-123",
            "2.4.0",
        )
        self.assertEqual("license-123", claims.license_id)
        self.assertEqual("product-123", claims.product_id)
        self.assertEqual(("analytics",), claims.features)
        self.assertEqual(5, claims.max_devices)

    def test_rejects_tampered_payload(self):
        envelope = json.loads(self._signed_envelope(self._claims()))
        envelope["payload"] = _b64url(b'{"tampered":true}')
        with self.assertRaises(LicenseValidationError) as raised:
            self.validator.validate_envelope(
                json.dumps(envelope),
                "product-123",
            )
        self.assertEqual(ValidationCode.INVALID_SIGNATURE, raised.exception.code)

    def test_rejects_license_for_different_product(self):
        with self.assertRaises(LicenseValidationError) as raised:
            self.validator.validate_envelope(
                self._signed_envelope(self._claims()),
                "another-product",
            )
        self.assertEqual(ValidationCode.PRODUCT_MISMATCH, raised.exception.code)

    def test_rejects_expired_license(self):
        claims = self._claims()
        claims["expiresAt"] = "2030-01-15T11:59:59Z"
        with self.assertRaises(LicenseValidationError) as raised:
            self.validator.validate_envelope(
                self._signed_envelope(claims),
                "product-123",
            )
        self.assertEqual(ValidationCode.EXPIRED, raised.exception.code)

    def test_rejects_disallowed_product_version(self):
        with self.assertRaises(LicenseValidationError) as raised:
            self.validator.validate_envelope(
                self._signed_envelope(self._claims()),
                "product-123",
                "3.0.0",
            )
        self.assertEqual(ValidationCode.VERSION_NOT_ALLOWED, raised.exception.code)

    def test_accepts_perpetual_license_without_expiration(self):
        claims = self._claims()
        claims["expiresAt"] = None
        claims["licenseType"] = "PERPETUAL"
        result = self.validator.validate_envelope(
            self._signed_envelope(claims),
            "product-123",
        )
        self.assertIsNone(result.expires_at)

    def test_accepts_shared_cross_language_test_vector(self):
        vector_path = Path(__file__).resolve().parents[2] / "test-vectors" / "signed-license.json"
        vector = json.loads(vector_path.read_text(encoding="utf-8"))
        validator = LicenseValidator.from_public_key(
            vector["keyId"],
            vector["publicKey"],
            now=lambda: NOW,
        )

        result = validator.validate_envelope(
            json.dumps(vector["envelope"]),
            vector["expectedProductId"],
            vector["expectedProductVersion"],
        )

        self.assertEqual("license-interop", result.license_id)

    def test_fetches_current_key_from_server(self):
        public_key = self.public_key

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                body = json.dumps({
                    "keyId": KEY_ID,
                    "algorithm": "Ed25519",
                    "publicKey": public_key,
                }).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, format, *args):
                return

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            validator = LicenseValidator.from_server(
                "http://127.0.0.1:{}".format(server.server_port),
                now=lambda: NOW,
            )
            result = validator.validate_envelope(
                self._signed_envelope(self._claims()),
                "product-123",
            )
            self.assertEqual("license-123", result.license_id)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)

    def _signed_envelope(self, claims):
        payload = json.dumps(claims, separators=(",", ":"), sort_keys=True).encode("utf-8")
        signature = self.private_key.sign(payload)
        envelope = {
            "envelopeVersion": 1,
            "kid": KEY_ID,
            "payload": _b64url(payload),
            "signature": _b64url(signature),
        }
        return json.dumps(envelope, separators=(",", ":"), sort_keys=True)

    @staticmethod
    def _claims():
        return {
            "allowedVersions": ["2.4.0"],
            "customerId": "customer-123",
            "expiresAt": "2030-12-31T23:59:59.999999Z",
            "features": ["analytics"],
            "issuedAt": "2030-01-01T00:00:00Z",
            "kid": KEY_ID,
            "licenseId": "license-123",
            "licenseType": "SUBSCRIPTION",
            "maxDevices": 5,
            "organizationId": "organization-123",
            "payloadVersion": 1,
            "productId": "product-123",
            "validFrom": "2030-01-01T00:00:00Z",
        }


def _b64url(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


if __name__ == "__main__":
    unittest.main()
