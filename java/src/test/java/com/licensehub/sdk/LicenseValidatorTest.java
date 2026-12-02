package com.licensehub.sdk;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import com.sun.net.httpserver.HttpServer;

import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

class LicenseValidatorTest {

    private static final String KEY_ID = "test-key";
    private static final Instant NOW = Instant.parse("2030-01-15T12:00:00Z");
    private static final ObjectMapper JSON = new ObjectMapper();

    private KeyPair keyPair;
    private LicenseValidator validator;

    @BeforeEach
    void setUp() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("Ed25519");
        keyPair = generator.generateKeyPair();
        String publicKey = Base64.getEncoder().encodeToString(keyPair.getPublic().getEncoded());
        validator = new LicenseValidator(
                Map.of(KEY_ID, publicKey),
                Clock.fixed(NOW, ZoneOffset.UTC)
        );
    }

    @Test
    void validatesSignedLicenseAndReturnsClaims() throws Exception {
        LicenseClaims claims = validator.validateEnvelope(
                signedEnvelope(validClaims()),
                "product-123",
                "2.4.0"
        );

        assertEquals("license-123", claims.licenseId());
        assertEquals("product-123", claims.productId());
        assertEquals(List.of("analytics"), claims.features());
        assertEquals(5, claims.maxDevices());
    }

    @Test
    void rejectsTamperedPayload() throws Exception {
        Map<String, Object> claims = validClaims();
        claims.put("productId", "different-product");
        String envelope = signedEnvelope(claims);
        ObjectNode modifiedEnvelope = (ObjectNode) JSON.readTree(envelope);
        modifiedEnvelope.put("payload", Base64.getUrlEncoder().withoutPadding()
                .encodeToString("{\"tampered\":true}".getBytes(StandardCharsets.UTF_8)));

        LicenseValidationException exception = assertThrows(
                LicenseValidationException.class,
                () -> validator.validateEnvelope(JSON.writeValueAsString(modifiedEnvelope), "product-123")
        );

        assertEquals(LicenseValidationException.Code.INVALID_SIGNATURE, exception.getCode());
    }

    @Test
    void rejectsLicenseForDifferentProduct() throws Exception {
        LicenseValidationException exception = assertThrows(
                LicenseValidationException.class,
                () -> validator.validateEnvelope(signedEnvelope(validClaims()), "another-product")
        );

        assertEquals(LicenseValidationException.Code.PRODUCT_MISMATCH, exception.getCode());
    }

    @Test
    void rejectsExpiredLicense() throws Exception {
        Map<String, Object> claims = validClaims();
        claims.put("expiresAt", "2030-01-15T11:59:59Z");

        LicenseValidationException exception = assertThrows(
                LicenseValidationException.class,
                () -> validator.validateEnvelope(signedEnvelope(claims), "product-123")
        );

        assertEquals(LicenseValidationException.Code.EXPIRED, exception.getCode());
    }

    @Test
    void rejectsDisallowedProductVersion() throws Exception {
        LicenseValidationException exception = assertThrows(
                LicenseValidationException.class,
                () -> validator.validateEnvelope(
                        signedEnvelope(validClaims()),
                        "product-123",
                        "3.0.0"
                )
        );

        assertEquals(LicenseValidationException.Code.VERSION_NOT_ALLOWED, exception.getCode());
    }

    @Test
    void acceptsPerpetualLicenseWithoutExpiration() throws Exception {
        Map<String, Object> claims = validClaims();
        claims.put("expiresAt", null);
        claims.put("licenseType", "PERPETUAL");

        LicenseClaims result = validator.validateEnvelope(
                signedEnvelope(claims),
                "product-123"
        );

        assertNull(result.expiresAt());
    }

    @Test
    void acceptsSharedCrossLanguageTestVector() throws Exception {
        try (var fixtureStream = LicenseValidatorTest.class.getResourceAsStream(
                "/test-vectors/signed-license.json"
        )) {
            assertNotNull(fixtureStream);
            var vector = JSON.readTree(fixtureStream);
            LicenseValidator sharedValidator = new LicenseValidator(
                    Map.of(vector.get("keyId").asText(), vector.get("publicKey").asText()),
                    Clock.fixed(NOW, ZoneOffset.UTC)
            );

            LicenseClaims result = sharedValidator.validateEnvelope(
                    JSON.writeValueAsString(vector.get("envelope")),
                    vector.get("expectedProductId").asText(),
                    vector.get("expectedProductVersion").asText()
            );

            assertEquals("license-interop", result.licenseId());
        }
    }

    @Test
    void fetchesCurrentKeyFromServer() throws Exception {
        String encodedPublicKey = Base64.getEncoder().encodeToString(keyPair.getPublic().getEncoded());
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/api/v1/signing-keys/current", exchange -> {
            byte[] response = JSON.writeValueAsBytes(Map.of(
                    "keyId", KEY_ID,
                    "algorithm", "Ed25519",
                    "publicKey", encodedPublicKey
            ));
            exchange.getResponseHeaders().add("Content-Type", "application/json");
            exchange.sendResponseHeaders(200, response.length);
            try (var output = exchange.getResponseBody()) {
                output.write(response);
            }
        });
        server.start();
        try {
            Instant now = Instant.now();
            Map<String, Object> claimsToValidate = validClaims();
            claimsToValidate.put("issuedAt", now.minusSeconds(1).toString());
            claimsToValidate.put("validFrom", now.minusSeconds(1).toString());
            claimsToValidate.put("expiresAt", now.plusSeconds(3600).toString());
            LicenseValidator remoteValidator = LicenseValidator.fromServer(
                    URI.create("http://127.0.0.1:" + server.getAddress().getPort())
            );

            LicenseClaims claims = remoteValidator.validateEnvelope(
                    signedEnvelope(claimsToValidate),
                    "product-123"
            );

            assertEquals("license-123", claims.licenseId());
        } finally {
            server.stop(0);
        }
    }

    private String signedEnvelope(Map<String, Object> claims) throws Exception {
        byte[] payload = JSON.writeValueAsBytes(claims);
        Signature signer = Signature.getInstance("Ed25519");
        signer.initSign(keyPair.getPrivate());
        signer.update(payload);

        Map<String, Object> envelope = new HashMap<>();
        envelope.put("envelopeVersion", 1);
        envelope.put("kid", KEY_ID);
        envelope.put("payload", Base64.getUrlEncoder().withoutPadding().encodeToString(payload));
        envelope.put("signature", Base64.getUrlEncoder().withoutPadding().encodeToString(signer.sign()));
        return JSON.writeValueAsString(envelope);
    }

    private static Map<String, Object> validClaims() {
        Map<String, Object> claims = new HashMap<>();
        claims.put("allowedVersions", new ArrayList<>(List.of("2.4.0")));
        claims.put("customerId", "customer-123");
        claims.put("expiresAt", "2030-12-31T23:59:59.999999Z");
        claims.put("features", new ArrayList<>(List.of("analytics")));
        claims.put("issuedAt", "2030-01-01T00:00:00Z");
        claims.put("kid", KEY_ID);
        claims.put("licenseId", "license-123");
        claims.put("licenseType", "SUBSCRIPTION");
        claims.put("maxDevices", 5);
        claims.put("organizationId", "organization-123");
        claims.put("payloadVersion", 1);
        claims.put("productId", "product-123");
        claims.put("validFrom", "2030-01-01T00:00:00Z");
        return claims;
    }
}
