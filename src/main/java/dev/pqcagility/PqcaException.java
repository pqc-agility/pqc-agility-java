package dev.pqcagility;

/**
 * A failed call: a reason code from the library (such as {@code invalid_request},
 * {@code verification_failed}, {@code store_unavailable}) and a message without secrets.
 */
public final class PqcaException extends RuntimeException {
  private static final long serialVersionUID = 1L;

  private final String reason;
  private final String detail;
  private final String correlationId;

  public PqcaException(String reason, String message) {
    this(reason, message, null);
  }

  public PqcaException(String reason, String message, String correlationId) {
    super(reason + ": " + message);
    this.reason = reason;
    this.detail = message;
    this.correlationId = correlationId;
  }

  /** The reason code, for example {@code store_unavailable}. */
  public String reason() {
    return reason;
  }

  /** The message without the reason code. */
  public String detail() {
    return detail;
  }

  /** The correlation id of the call, when the library reported one; otherwise null. */
  public String correlationId() {
    return correlationId;
  }
}
