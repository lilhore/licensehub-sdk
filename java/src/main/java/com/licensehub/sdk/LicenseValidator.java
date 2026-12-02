package com.licensehub.sdk;

import com.fasterxml.jackson.core.JsonFactory;
import com.fasterxml.jackson.core.StreamReadFeature;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.time.Clock;
import java.time.DateTimeException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.ConcurrentHashMap;

public final class LicenseValidator {

    private static final int ENVELOPE_VERSION = 1;
    private static final int PAYLOAD_VERSION = 1;
    private static final int MAX_ENVELOPE_BYTES = 1_048_576;
    private static final int MAX_KEY_RESPONSE_BYTES = 65_536;
    private static final ObjectMapper JSON = new ObjectMapper(
            JsonFactory.builder()
                    .enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION)
                    .build()
    ).enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS);

    private final SigningKeyResolver keyResolver;
    private final Clock clock;

    public LicenseValidator(Map<String, String> trustedPublicKeys) {
        this(trustedPublicKeys, Clock.systemUTC());
    }

    public LicenseValidator(Map<String, String> trustedPublicKeys, Clock clock) {
        Map<String, String> keys = Map.copyOf(trustedPublicKeys);
        if (keys.isEmpty()) {
            throw new IllegalArgumentException("At least one trusted signing key is required.");
        }
        this.keyResolver = keyId -> {
            String encodedKey = keys.get(keyId);
            if (encodedKey == null) {
                throw failure(
                        LicenseValidationException.Code.UNKNOWN_SIGNING_KEY,
                        "No trusted public key is configured for key ID " + keyId + "."
                );
            }
            return decodePublicKey(encodedKey);
        };
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    public LicenseValidator(SigningKeyResolver keyResolver, Clock clock) {
        this.keyResolver = Objects.requireNonNull(keyResolver, "keyResolver");
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    public static LicenseValidator fromServer(URI serverBaseUrl) {
        Objects.requireNonNull(serverBaseUrl, "serverBaseUrl");
        return new LicenseValidator(new CurrentSigningKeyResolver(keyEndpoint(serverBaseUrl)), Clock.systemUTC());
    }

    public LicenseClaims validateFile(Path licenseFile, String expectedProductId)
            throws IOException, LicenseValidationException {
        return validateFile(licenseFile, expectedProductId, null);
    }

    public LicenseClaims validateFile(
            Path licenseFile,
            String expectedProductId,
            String expectedProductVersion
    ) throws IOException, LicenseValidationException {
        Objects.requireNonNull(licenseFile, "licenseFile");
        try (InputStream input = Files.newInputStream(licenseFile)) {
            byte[] content = input.readNBytes(MAX_ENVELOPE_BYTES + 1);
            if (content.length > MAX_ENVELOPE_BYTES) {
                throw failure(
                        LicenseValidationException.Code.INVALID_ENVELOPE,
                        "The license file exceeds the maximum supported size."
                );
            }
            return validateEnvelope(content, expectedProductId, expectedProductVersion);
        }
    }

    public LicenseClaims validateEnvelope(String envelopeJson, String expectedProductId)
            throws LicenseValidationException {
        return validateEnvelope(envelopeJson, expectedProductId, null);
    }

    public LicenseClaims validateEnvelope(
            String envelopeJson,
            String expectedProductId,
            String expectedProductVersion
    ) throws LicenseValidationException {
        Objects.requireNonNull(envelopeJson, "envelopeJson");
        return validateEnvelope(
                envelopeJson.getBytes(StandardCharsets.UTF_8),
                expectedProductId,
                expectedProductVersion
        );
    }

    public LicenseClaims validateEnvelope(byte[] envelopeJson, String expectedProductId)
            throws LicenseValidationException {
        return validateEnvelope(envelopeJson, expectedProductId, null);
    }

    public LicenseClaims validateEnvelope(
            byte[] envelopeJson,
            String expectedProductId,
            String expectedProductVersion
    ) throws LicenseValidationException {
        if (expectedProductId == null || expectedProductId.isBlank()) {
            throw new IllegalArgumentException("expectedProductId must not be blank.");
        }
        if (envelopeJson == null || envelopeJson.length == 0 || envelopeJson.length > MAX_ENVELOPE_BYTES) {
            throw failure(
                    LicenseValidationException.Code.INVALID_ENVELOPE,
                    "The license envelope is empty or exceeds the maximum supported size."
            );
        }

        JsonNode envelope = parseJson(
                envelopeJson,
                LicenseValidationException.Code.INVALID_ENVELOPE,
                "The license envelope is not valid JSON."
        );
        if (!envelope.isObject()) {
            throw failure(
                    LicenseValidationException.Code.INVALID_ENVELOPE,
                    "The license envelope must be a JSON object."
            );
        }

        int envelopeVersion = requiredInt(
                envelope,
                "envelopeVersion",
                LicenseValidationException.Code.INVALID_ENVELOPE
        );
        if (envelopeVersion != ENVELOPE_VERSION) {
            throw failure(
                    LicenseValidationException.Code.UNSUPPORTED_ENVELOPE_VERSION,
                    "Unsupported license envelope version: " + envelopeVersion + "."
            );
        }

        String keyId = requiredText(envelope, "kid", LicenseValidationException.Code.INVALID_ENVELOPE);
        byte[] payloadBytes = decodeBase64Url(
                requiredText(envelope, "payload", LicenseValidationException.Code.INVALID_ENVELOPE)
        );
        byte[] signatureBytes = decodeBase64Url(
                requiredText(envelope, "signature", LicenseValidationException.Code.INVALID_ENVELOPE)
        );
        PublicKey publicKey = keyResolver.resolve(keyId);
        verifySignature(publicKey, payloadBytes, signatureBytes);

        JsonNode payload = parseJson(
                payloadBytes,
                LicenseValidationException.Code.INVALID_CLAIMS,
                "The signed license payload is not valid JSON."
        );
        if (!payload.isObject()) {
            throw failure(
                    LicenseValidationException.Code.INVALID_CLAIMS,
                    "The signed license payload must be a JSON object."
            );
        }
        int payloadVersion = requiredInt(
                payload,
                "payloadVersion",
                LicenseValidationException.Code.INVALID_CLAIMS
        );
        if (payloadVersion != PAYLOAD_VERSION) {
            throw failure(
                    LicenseValidationException.Code.UNSUPPORTED_PAYLOAD_VERSION,
                    "Unsupported license payload version: " + payloadVersion + "."
            );
        }

        LicenseClaims claims = parseClaims(payload, payloadVersion);
        if (!keyId.equals(claims.keyId())) {
            throw failure(
                    LicenseValidationException.Code.INVALID_CLAIMS,
                    "The envelope and payload key IDs do not match."
            );
        }
        if (!expectedProductId.equals(claims.productId())) {
            throw failure(
                    LicenseValidationException.Code.PRODUCT_MISMATCH,
                    "This license was issued for a different product."
            );
        }
        Instant now = clock.instant();
        if (claims.validFrom().isAfter(now)) {
            throw failure(
                    LicenseValidationException.Code.NOT_YET_VALID,
                    "This license is not valid yet."
            );
        }
        if (claims.expiresAt() != null && !now.isBefore(claims.expiresAt())) {
            throw failure(
                    LicenseValidationException.Code.EXPIRED,
                    "This license has expired."
            );
        }
        if (expectedProductVersion != null
                && !claims.allowedVersions().isEmpty()
                && !claims.allowedVersions().contains(expectedProductVersion)) {
            throw failure(
                    LicenseValidationException.Code.VERSION_NOT_ALLOWED,
                    "This product version is not allowed by the license."
            );
        }
        return claims;
    }

    private static LicenseClaims parseClaims(JsonNode payload, int payloadVersion)
            throws LicenseValidationException {
        if (!payload.has("expiresAt")) {
            throw failure(
                    LicenseValidationException.Code.INVALID_CLAIMS,
                    "Missing expiresAt value."
            );
        }
        String expiresAtValue = optionalText(payload, "expiresAt");
        Instant expiresAt = expiresAtValue == null ? null : requiredInstant(expiresAtValue, "expiresAt");
        Instant validFrom = requiredInstant(
                requiredText(payload, "validFrom", LicenseValidationException.Code.INVALID_CLAIMS),
                "validFrom"
        );
        if (expiresAt != null && !expiresAt.isAfter(validFrom)) {
            throw failure(
                    LicenseValidationException.Code.INVALID_CLAIMS,
                    "The expiresAt claim must be after validFrom."
            );
        }
        int maxDevices = requiredInt(payload, "maxDevices", LicenseValidationException.Code.INVALID_CLAIMS);
        if (maxDevices < 1) {
            throw failure(
                    LicenseValidationException.Code.INVALID_CLAIMS,
                    "The maxDevices claim must be positive."
            );
        }
        return new LicenseClaims(
                payloadVersion,
                requiredText(payload, "kid", LicenseValidationException.Code.INVALID_CLAIMS),
                requiredText(payload, "licenseId", LicenseValidationException.Code.INVALID_CLAIMS),
                requiredText(payload, "organizationId", LicenseValidationException.Code.INVALID_CLAIMS),
                requiredText(payload, "customerId", LicenseValidationException.Code.INVALID_CLAIMS),
                requiredText(payload, "productId", LicenseValidationException.Code.INVALID_CLAIMS),
                requiredText(payload, "licenseType", LicenseValidationException.Code.INVALID_CLAIMS),
                requiredInstant(
                        requiredText(payload, "issuedAt", LicenseValidationException.Code.INVALID_CLAIMS),
                        "issuedAt"
                ),
                validFrom,
                expiresAt,
                maxDevices,
                requiredStringList(payload, "features"),
                requiredStringList(payload, "allowedVersions")
        );
    }

    private static JsonNode parseJson(
            byte[] bytes,
            LicenseValidationException.Code code,
            String message
    ) throws LicenseValidationException {
        try {
            JsonNode parsed = JSON.readTree(bytes);
            if (parsed == null) {
                throw failure(code, message);
            }
            return parsed;
        } catch (IOException exception) {
            throw new LicenseValidationException(
                    code,
                    message,
                    exception
            );
        }
    }

    private static URI keyEndpoint(URI serverBaseUrl) {
        String scheme = serverBaseUrl.getScheme();
        String host = serverBaseUrl.getHost();
        boolean localHttp = "http".equalsIgnoreCase(scheme)
                && host != null
                && (host.equalsIgnoreCase("localhost")
                        || host.equals("127.0.0.1")
                        || host.equals("::1")
                        || host.equals("[::1]"));
        if (host == null
                || serverBaseUrl.getUserInfo() != null
                || serverBaseUrl.getQuery() != null
                || serverBaseUrl.getFragment() != null
                || (!"https".equalsIgnoreCase(scheme) && !localHttp)) {
            throw new IllegalArgumentException(
                    "Use an HTTPS LicenseHub URL, or HTTP on loopback for local testing."
            );
        }
        String base = serverBaseUrl.toString().replaceAll("/+$", "");
        return URI.create(base + "/api/v1/signing-keys/current");
    }

    private static String requiredText(JsonNode object, String field, LicenseValidationException.Code code)
            throws LicenseValidationException {
        JsonNode value = object.get(field);
        if (value == null || !value.isTextual() || value.textValue().isBlank()) {
            throw failure(code, "Missing or invalid " + field + " value.");
        }
        return value.textValue();
    }

    private static String optionalText(JsonNode object, String field) throws LicenseValidationException {
        JsonNode value = object.get(field);
        if (value == null || value.isNull()) {
            return null;
        }
        if (!value.isTextual()) {
            throw failure(
                    LicenseValidationException.Code.INVALID_CLAIMS,
                    "Invalid " + field + " value."
            );
        }
        return value.textValue();
    }

    private static int requiredInt(JsonNode object, String field, LicenseValidationException.Code code)
            throws LicenseValidationException {
        JsonNode value = object.get(field);
        if (value == null || !value.isIntegralNumber() || !value.canConvertToInt()) {
            throw failure(code, "Missing or invalid " + field + " value.");
        }
        return value.intValue();
    }

    private static Instant requiredInstant(String value, String field) throws LicenseValidationException {
        try {
            return Instant.parse(value);
        } catch (DateTimeException exception) {
            throw new LicenseValidationException(
                    LicenseValidationException.Code.INVALID_CLAIMS,
                    "Invalid " + field + " timestamp.",
                    exception
            );
        }
    }

    private static List<String> requiredStringList(JsonNode object, String field)
            throws LicenseValidationException {
        JsonNode values = object.get(field);
        if (values == null || !values.isArray()) {
            throw failure(
                    LicenseValidationException.Code.INVALID_CLAIMS,
                    "Missing or invalid " + field + " list."
            );
        }
        List<String> result = new ArrayList<>();
        for (JsonNode value : values) {
            if (!value.isTextual()) {
                throw failure(
                        LicenseValidationException.Code.INVALID_CLAIMS,
                        "Invalid item in " + field + " list."
                );
            }
            result.add(value.textValue());
        }
        return List.copyOf(result);
    }

    private static byte[] decodeBase64Url(String value) throws LicenseValidationException {
        try {
            return Base64.getUrlDecoder().decode(value);
        } catch (IllegalArgumentException exception) {
            throw new LicenseValidationException(
                    LicenseValidationException.Code.INVALID_ENVELOPE,
                    "The envelope contains invalid URL-safe Base64 data.",
                    exception
            );
        }
    }

    private static PublicKey decodePublicKey(String encodedKey) throws LicenseValidationException {
        try {
            byte[] keyBytes = Base64.getDecoder().decode(encodedKey);
            return KeyFactory.getInstance("Ed25519").generatePublic(new X509EncodedKeySpec(keyBytes));
        } catch (GeneralSecurityException | IllegalArgumentException exception) {
            throw new LicenseValidationException(
                    LicenseValidationException.Code.INVALID_TRUSTED_KEY,
                    "The configured public key is not a valid X.509 Ed25519 key.",
                    exception
            );
        }
    }

    private static void verifySignature(PublicKey publicKey, byte[] payload, byte[] signatureBytes)
            throws LicenseValidationException {
        try {
            Signature verifier = Signature.getInstance("Ed25519");
            verifier.initVerify(publicKey);
            verifier.update(payload);
            if (!verifier.verify(signatureBytes)) {
                throw failure(
                        LicenseValidationException.Code.INVALID_SIGNATURE,
                        "The license signature is invalid."
                );
            }
        } catch (GeneralSecurityException exception) {
            throw new LicenseValidationException(
                    LicenseValidationException.Code.INVALID_SIGNATURE,
                    "The license signature could not be verified.",
                    exception
            );
        }
    }

    private static LicenseValidationException failure(
            LicenseValidationException.Code code,
            String message
    ) {
        return new LicenseValidationException(code, message);
    }

    private static final class CurrentSigningKeyResolver implements SigningKeyResolver {

        private final URI endpoint;
        private final HttpClient httpClient;
        private final Map<String, PublicKey> cache = new ConcurrentHashMap<>();

        private CurrentSigningKeyResolver(URI endpoint) {
            this.endpoint = endpoint;
            this.httpClient = HttpClient.newBuilder()
                    .connectTimeout(java.time.Duration.ofSeconds(5))
                    .build();
        }

        @Override
        public PublicKey resolve(String keyId) throws LicenseValidationException {
            PublicKey cached = cache.get(keyId);
            if (cached != null) {
                return cached;
            }

            HttpRequest request = HttpRequest.newBuilder(endpoint)
                    .timeout(java.time.Duration.ofSeconds(10))
                    .header("Accept", "application/json")
                    .GET()
                    .build();
            HttpResponse<InputStream> response;
            try {
                response = httpClient.send(request, HttpResponse.BodyHandlers.ofInputStream());
            } catch (IOException exception) {
                throw new LicenseValidationException(
                        LicenseValidationException.Code.KEY_FETCH_FAILED,
                        "Unable to fetch the LicenseHub signing key.",
                        exception
                );
            } catch (InterruptedException exception) {
                Thread.currentThread().interrupt();
                throw new LicenseValidationException(
                        LicenseValidationException.Code.KEY_FETCH_FAILED,
                        "Fetching the LicenseHub signing key was interrupted.",
                        exception
                );
            }
            if (response.statusCode() != 200) {
                try (InputStream body = response.body()) {
                    body.readNBytes(MAX_KEY_RESPONSE_BYTES + 1);
                } catch (IOException exception) {
                    throw new LicenseValidationException(
                            LicenseValidationException.Code.KEY_FETCH_FAILED,
                            "Unable to read the signing-key error response.",
                            exception
                    );
                }
                throw failure(
                        LicenseValidationException.Code.KEY_FETCH_FAILED,
                        "The signing-key endpoint returned HTTP " + response.statusCode() + "."
                );
            }

            byte[] responseBytes;
            try (InputStream body = response.body()) {
                responseBytes = body.readNBytes(MAX_KEY_RESPONSE_BYTES + 1);
            } catch (IOException exception) {
                throw new LicenseValidationException(
                        LicenseValidationException.Code.KEY_FETCH_FAILED,
                        "Unable to read the LicenseHub signing-key response.",
                        exception
                );
            }
            if (responseBytes.length > MAX_KEY_RESPONSE_BYTES) {
                throw failure(
                        LicenseValidationException.Code.KEY_FETCH_FAILED,
                        "The signing-key response exceeds the maximum supported size."
                );
            }

            JsonNode body = parseJson(
                    responseBytes,
                    LicenseValidationException.Code.KEY_FETCH_FAILED,
                    "The signing-key response is invalid."
            );
            String algorithm = requiredText(body, "algorithm", LicenseValidationException.Code.KEY_FETCH_FAILED);
            if (!"Ed25519".equals(algorithm)) {
                throw failure(
                        LicenseValidationException.Code.UNSUPPORTED_ALGORITHM,
                        "The LicenseHub signing-key endpoint returned an unsupported algorithm."
                );
            }
            String currentKeyId = requiredText(body, "keyId", LicenseValidationException.Code.KEY_FETCH_FAILED);
            if (!keyId.equals(currentKeyId)) {
                throw failure(
                        LicenseValidationException.Code.UNKNOWN_SIGNING_KEY,
                        "The current signing key does not match license key ID " + keyId + "."
                );
            }
            PublicKey publicKey = decodePublicKey(
                    requiredText(body, "publicKey", LicenseValidationException.Code.KEY_FETCH_FAILED)
            );
            cache.put(keyId, publicKey);
            return publicKey;
        }
    }
}
