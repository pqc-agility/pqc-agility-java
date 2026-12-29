package dev.pqcagility;

import static dev.pqcagility.Pqca.req;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.UncheckedIOException;
import java.nio.ByteBuffer;
import java.nio.channels.SeekableByteChannel;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * The sans-I/O core (io = native): the same byte formats and rules as {@link Engine}, with keys
 * the application supplies. No database, network or file access; calls only compute.
 *
 * <p>Create it with {@code new Core(Map.of("config_version", 1, "profile", "development", "io",
 * "native"))}. Optional arguments may be null.
 */
public final class Core extends Handle {
  public Core(Map<String, ?> config) {
    super("core", config);
  }

  /** Imports one key set (encryption, authentication, optional blind-index keys, Base64 material
   * in the stored formats); returns its keys id. */
  public String importFieldKeys(Object encryption, Object authentication, List<?> blindIndex) {
    Map<String, Object> r = req("encryption", encryption, "authentication", authentication);
    if (blindIndex != null && !blindIndex.isEmpty()) r.put("blind_index", blindIndex);
    return str(call("import_field_keys", r).get("keys_id"));
  }

  /** Drops a key set (its material is wiped); returns whether it was held. */
  public boolean releaseKeys(String keysId) {
    return Boolean.TRUE.equals(call("release_keys", req("keys_id", keysId)).get("released"));
  }

  /** Encrypts and signs a field value: binding, ciphertext_b64, signature_b64, blind_index_b64,
   * row_version. */
  public Map<String, Object> protectField(String keysId, String table, String column, List<String> recordPk,
      byte[] plaintext, String normalizedForIndex, Long rowVersion) {
    return call("protect_field", req("keys_id", keysId, "table", table, "column", column, "record_pk", recordPk,
        "row_version", rowVersion, "plaintext_b64", b64(plaintext), "normalized_for_index", normalizedForIndex));
  }

  /** Verifies, then decrypts a value of this record and column. */
  public byte[] openField(String keysId, String table, String column, List<String> recordPk, Map<String, ?> value,
      Long rowVersion) {
    return unb64(call("open_field", req("keys_id", keysId, "table", table, "column", column,
        "record_pk", recordPk, "row_version", rowVersion, "value", value)).get("plaintext_b64"));
  }

  /** Blind indexes of a normalized value, one per usable blind-index key. */
  public List<byte[]> blindIndexes(String keysId, String table, String column, String normalized) {
    Object r = call("blind_indexes", req("keys_id", keysId, "table", table, "column", column,
        "normalized", normalized)).get("blind_indexes_b64");
    List<byte[]> out = new ArrayList<>();
    if (r instanceof List<?> l) for (Object o : l) out.add(unb64(o));
    return out;
  }

  public Map<String, Object> protectLogField(String keysId, String logStream, String fieldName, String logEventId,
      byte[] plaintext) {
    return call("protect_log_field", req("keys_id", keysId, "log_stream", logStream, "field_name", fieldName,
        "log_event_id", logEventId, "plaintext_b64", b64(plaintext)));
  }

  public byte[] openLogField(String keysId, String logStream, String fieldName, String logEventId,
      Map<String, ?> value) {
    return unb64(call("open_log_field", req("keys_id", keysId, "log_stream", logStream, "field_name", fieldName,
        "log_event_id", logEventId, "value", value)).get("plaintext_b64"));
  }

  // ---- Files

  /** Seals a file: reads src to its end and writes the sealed object to dst. Returns the file's
   * details (digest, chunk count, length). Neither stream is closed. */
  public Map<String, Object> sealFile(String keysId, String fileId, InputStream src, OutputStream dst, int chunkSize) {
    Map<String, Object> start = call("seal_file_start", req("keys_id", keysId, "file_id", fileId,
        "chunk_size", chunkSize));
    Object state = start.get("file_state_id");
    Map<String, Object> r;
    try {
      dst.write(unb64(start.get("prefix_b64")));
      byte[] cur = readFully(src, chunkSize);
      while (true) {
        byte[] next = cur.length == chunkSize ? readFully(src, chunkSize) : new byte[0];
        boolean last = next.length == 0;
        if (cur.length > 0 || last) {
          Map<String, Object> c = call("seal_file_chunk", req("file_state_id", state,
              "plaintext_b64", b64(cur), "is_final", last));
          dst.write(unb64(c.get("ciphertext_b64")));
        }
        if (last) break;
        cur = next;
      }
      r = call("seal_file_finish", req("file_state_id", state));
    } catch (IOException | RuntimeException e) {
      call("file_close", req("file_state_id", state));
      if (e instanceof IOException io) throw new UncheckedIOException(io);
      throw (RuntimeException) e;
    }
    try {
      dst.write(unb64(r.remove("suffix_b64")));
    } catch (IOException e) {
      throw new UncheckedIOException(e);
    }
    return r;
  }

  public Map<String, Object> sealFile(String keysId, String fileId, InputStream src, OutputStream dst) {
    return sealFile(keysId, fileId, src, dst, 1024 * 1024);
  }

  /** Opens a sealed file read from src (a channel that can seek, such as a FileChannel: the
   * footer is read first) and writes the plaintext to dst. Every chunk is verified before its
   * plaintext is written. Returns the plaintext length. */
  public long openFile(String keysId, SeekableByteChannel src, OutputStream dst) {
    return openFile(keysId, src, dst, null);
  }

  /** Like {@link #openFile(String, SeekableByteChannel, OutputStream)}, but with expectedFileId
   * (the file_id stored with the object's reference) another file, even a valid one under the same
   * keys, fails with context_mismatch before anything is written. */
  public long openFile(String keysId, SeekableByteChannel src, OutputStream dst, String expectedFileId) {
    try {
      long end = src.size();
      if (end < 16) throw new PqcaException("invalid_request", "the sealed object is too short");
      // Lengths are unsigned 64-bit numbers from the object itself: bounded before any arithmetic.
      long plen = within(call("file_prefix_length", req("head_b64", b64(readAt(src, 0, 8)))).get("length"), end);
      long flen = within(call("file_footer_length", req("tail_b64", b64(readAt(src, end - 8, 8)))).get("length"), end);
      if (plen > end - 8 - flen) throw new PqcaException("invalid_request", "the sealed object is truncated");
      if (plen > Integer.MAX_VALUE || flen > Integer.MAX_VALUE) {
        throw new PqcaException("size_limit_exceeded", "the sealed object's header is too large");
      }
      byte[] prefix = readAt(src, 0, (int) plen);
      byte[] footer = readAt(src, end - 8 - flen, (int) flen);
      Map<String, Object> request = req("keys_id", keysId, "prefix_b64", b64(prefix), "footer_b64", b64(footer));
      if (expectedFileId != null) request.put("file_id", expectedFileId);
      Map<String, Object> info = call("open_file_start", request);
      Object state = info.get("file_state_id");
      try {
        long count = num(info.get("chunk_count"));
        for (long index = 0; index < count; index++) {
          Map<String, Object> loc = call("file_chunk_location", req("file_state_id", state, "index", index));
          long offset = within(loc.get("offset"), end);
          long length = within(loc.get("length"), end - offset);
          if (length > Integer.MAX_VALUE) throw new PqcaException("size_limit_exceeded", "a chunk is too large");
          byte[] ct = readAt(src, offset, (int) length);
          Map<String, Object> r = call("open_file_chunk", req("file_state_id", state, "index", index,
              "ciphertext_b64", b64(ct)));
          dst.write(unb64(r.get("plaintext_b64")));
        }
      } finally {
        call("file_close", req("file_state_id", state));
      }
      return num(info.get("plaintext_length"));
    } catch (IOException e) {
      throw new UncheckedIOException(e);
    }
  }

  /** A length the library read from a sealed object, if it is at most max; otherwise invalid_request. */
  private static long within(Object v, long max) {
    java.math.BigInteger n;
    try {
      n = new java.math.BigInteger(String.valueOf(v));
    } catch (NumberFormatException e) {
      throw new PqcaException("internal", "the library answered without the expected number");
    }
    if (n.signum() < 0 || n.compareTo(java.math.BigInteger.valueOf(max)) > 0) {
      throw new PqcaException("invalid_request", "the sealed object is truncated");
    }
    return n.longValueExact();
  }

  private static byte[] readFully(InputStream in, int n) throws IOException {
    return in.readNBytes(n);
  }

  /** Exactly length bytes at position, or invalid_request. */
  private static byte[] readAt(SeekableByteChannel ch, long position, int length) throws IOException {
    ByteBuffer buf = ByteBuffer.allocate(length);
    ch.position(position);
    while (buf.hasRemaining()) {
      if (ch.read(buf) <= 0) throw new PqcaException("invalid_request", "the sealed object is truncated");
    }
    return buf.array();
  }

  // ---- Mode C

  public Map<String, Object> protectSubjectField(String keysId, String table, String column, List<String> recordPk,
      String dataSubjectId, String subjectKeyId, byte[] subjectKey, byte[] plaintext, String normalizedForIndex) {
    return call("protect_subject_field", req("keys_id", keysId, "table", table, "column", column,
        "record_pk", recordPk, "data_subject_id", dataSubjectId, "subject_key_id", subjectKeyId,
        "subject_key_b64", b64(subjectKey), "plaintext_b64", b64(plaintext),
        "normalized_for_index", normalizedForIndex));
  }

  /** Verifies a Mode C value; returns a verified id for {@link #decryptSubjectField}. */
  public String verifySubjectField(String keysId, String table, String column, List<String> recordPk,
      String dataSubjectId, String subjectKeyId, Map<String, ?> value) {
    return str(call("verify_subject_field", req("keys_id", keysId, "table", table, "column", column,
        "record_pk", recordPk, "data_subject_id", dataSubjectId, "subject_key_id", subjectKeyId,
        "value", value)).get("verified_id"));
  }

  public byte[] decryptSubjectField(String verifiedId, byte[] subjectKey) {
    return unb64(call("decrypt_subject_field", req("verified_id", verifiedId,
        "subject_key_b64", b64(subjectKey))).get("plaintext_b64"));
  }

  // ---- Messages

  public String importWireKeys(Object signer, Object recipient) {
    return str(call("import_wire_keys", req("signer", signer, "recipient", recipient)).get("keys_id"));
  }

  @SuppressWarnings("unchecked")
  public Map<String, Object> parseWire(String envelope) {
    return (Map<String, Object>) call("parse_wire", req("envelope", envelope)).get("header");
  }

  public String sealWire(String keysId, Map<String, ?> header, byte[] payload) {
    return str(call("seal_wire", req("keys_id", keysId, "header", header, "payload_b64", b64(payload)))
        .get("envelope"));
  }

  /** Opens an envelope; the answer's {@code payload_b64} is decoded into {@code payload} (byte[]). */
  public Map<String, Object> openWire(String keysId, String envelope, String receiverOrgId, String channel,
      long nowEpochMs, long windowMs, boolean messageIdSeen, Long lastSequence, String endpoint) {
    Map<String, Object> r = call("open_wire", req("keys_id", keysId, "envelope", envelope,
        "receiver_org_id", receiverOrgId, "channel", channel, "now_epoch_ms", Long.toString(nowEpochMs),
        "window_ms", Long.toString(windowMs), "message_id_seen", messageIdSeen,
        "last_sequence", lastSequence == null ? null : lastSequence.toString(), "endpoint", endpoint));
    r.put("payload", unb64(r.remove("payload_b64")));
    return r;
  }

  // ---- Provider operations

  /** A key pair: the private key and the public key (null for symmetric keys). */
  public record KeyPair(byte[] privateKey, byte[] publicKey) {}

  /** A new key of the algorithm. */
  public KeyPair generateKey(String algorithm) {
    Map<String, Object> r = call("generate_key", req("algorithm", algorithm));
    Object pub = r.get("public_key_b64");
    return new KeyPair(unb64(r.get("secret_b64")), pub == null ? null : unb64(pub));
  }

  /** A KEM ciphertext and the shared secret, for the holder of publicKey. */
  public record Encapsulation(byte[] ciphertext, byte[] sharedSecret) {}

  public Encapsulation kemEncapsulate(String algorithm, byte[] publicKey) {
    Map<String, Object> r = call("kem_encapsulate", req("algorithm", algorithm, "public_key_b64", b64(publicKey)));
    return new Encapsulation(unb64(r.get("ciphertext_b64")), unb64(r.get("shared_secret_b64")));
  }

  public byte[] kemDecapsulate(String algorithm, byte[] privateKey, byte[] ciphertext) {
    return unb64(call("kem_decapsulate", req("algorithm", algorithm, "private_key_b64", b64(privateKey),
        "ciphertext_b64", b64(ciphertext))).get("shared_secret_b64"));
  }

  public byte[] sign(String algorithm, byte[] privateKey, byte[] message, byte[] context) {
    return unb64(call("sign", req("algorithm", algorithm, "private_key_b64", b64(privateKey),
        "message_b64", b64(message), "context_b64", b64(context == null ? new byte[0] : context)))
        .get("signature_b64"));
  }

  public byte[] sign(String algorithm, byte[] privateKey, byte[] message) {
    return sign(algorithm, privateKey, message, null);
  }

  public boolean verify(String algorithm, byte[] publicKey, byte[] message, byte[] signature, byte[] context) {
    return Boolean.TRUE.equals(call("verify", req("algorithm", algorithm, "public_key_b64", b64(publicKey),
        "message_b64", b64(message), "signature_b64", b64(signature),
        "context_b64", b64(context == null ? new byte[0] : context))).get("valid"));
  }

  public boolean verify(String algorithm, byte[] publicKey, byte[] message, byte[] signature) {
    return verify(algorithm, publicKey, message, signature, null);
  }

  public byte[] mac(String algorithm, byte[] key, byte[] data) {
    return unb64(call("mac", req("algorithm", algorithm, "key_b64", b64(key), "data_b64", b64(data)))
        .get("tag_b64"));
  }

  public byte[] digest(String algorithm, byte[] data) {
    return unb64(call("digest", req("algorithm", algorithm, "data_b64", b64(data))).get("digest_b64"));
  }

  public byte[] randomBytes(int length) {
    return unb64(call("random_bytes", req("length", length)).get("bytes_b64"));
  }
}
