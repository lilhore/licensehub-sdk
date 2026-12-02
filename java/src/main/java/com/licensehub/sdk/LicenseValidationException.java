package com.licensehub.sdk;

public final class LicenseValidationException extends Exception {

    private static final long serialVersionUID = 1L;

    public enum Code {
        INVALID_ENVELOPE,
        UNSUPPORTED_ENVELOPE_VERSION,
        UNKNOWN_SIGNING_KEY,
        INVALID_TRUSTED_KEY,
        UNSUPPORTED_ALGORITHM,
        INVALID_SIGNATURE,
        UNSUPPORTED_PAYLOAD_VERSION,
        INVALID_CLAIMS,
        PRODUCT_MISMATCH,
        NOT_YET_VALID,
        EXPIRED,
        VERSION_NOT_ALLOWED,
        KEY_FETCH_FAILED
    }

    private final Code code;

    public LicenseValidationException(Code code, String message) {
        super(message);
        this.code = code;
    }

    public LicenseValidationException(Code code, String message, Throwable cause) {
        super(message, cause);
        this.code = code;
    }

    public Code getCode() {
        return code;
    }
}
