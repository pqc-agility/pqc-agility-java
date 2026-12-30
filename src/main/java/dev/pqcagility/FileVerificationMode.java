package dev.pqcagility;

/** How a whole sealed file is opened. */
public enum FileVerificationMode {
  /** Every chunk is checked before any plaintext is written (two passes over the source). */
  WHOLE_FILE("whole_file"),
  /** Each chunk is written once it is checked: if opening fails, discard what was written. */
  PROGRESSIVE("progressive");

  private final String wire;

  FileVerificationMode(String wire) {
    this.wire = wire;
  }

  /** The name in the specification: whole_file or progressive. */
  public String wireName() {
    return wire;
  }
}
