package io.janus.scim;

/** A SCIM protocol error (RFC 7644 section 3.12). */
public class ScimException extends RuntimeException {
    final int status;
    final String scimType;

    public ScimException(int status, String scimType, String detail) {
        super(detail);
        this.status = status;
        this.scimType = scimType;
    }
}
