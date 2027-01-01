package dev.pqcagility;

import static dev.pqcagility.Pqca.req;

import java.io.InputStream;
import java.io.OutputStream;
import java.nio.channels.SeekableByteChannel;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * The runtime engine of one service: protects and opens fields, answers blind-index queries,
 * seals and opens messages. The library's adapters read keys and policies (io = rust), so calls
 * reach the database and the secrets store and may take as long as they do.
 *
 * <p>Open it with {@code new Engine(config)}, where config is the deployment configuration
 * (spec/interfaces/schemas/deployment-config-v1.schema.json) as a map. Database credentials come
 * from the environment, never from the configuration. Optional arguments may be null.
 */
public final class Engine extends Handle {
  public Engine(Map<String, ?> config) {
    super("engine", config);
  }

  /** Encrypts and signs a field value; returns the stored form (ciphertext, signature, blind
   * index, key binding) for the application to write. */
  public Map<String, Object> protectField(String table, String column, List<String> recordPk, byte[] plaintext,
      String orgId, Long rowVersion) {
    return call("protect_field", req("table", table, "column", column, "record_pk", recordPk,
        "row_version", rowVersion, "org_id", orgId, "plaintext_b64", b64(plaintext)));
  }

  public Map<String, Object> protectField(String table, String column, List<String> recordPk, byte[] plaintext) {
    return protectField(table, column, recordPk, plaintext, null, null);
  }

  /** Verifies, then decrypts a stored value of this record and column. */
  public byte[] openField(String table, String column, List<String> recordPk, Map<String, ?> value, Long rowVersion) {
    return unb64(call("open_field", req("table", table, "column", column, "record_pk", recordPk,
        "row_version", rowVersion, "value", value)).get("plaintext_b64"));
  }

  public byte[] openField(String table, String column, List<String> recordPk, Map<String, ?> value) {
    return openField(table, column, recordPk, value, null);
  }

  // ---- Files (Blueprint Section 9.4): the engine resolves the keys by key label.

  /** Seals src under the current version of keyLabel and writes the sealed object to dst.
   * Returns file_id (a new UUIDv7: keep it with the object's reference), binding,
   * file_signature_b64, chunk_count, plaintext_length and object_length. orgId may be null.
   * Neither stream is closed. */
  public Map<String, Object> protectFile(InputStream src, OutputStream dst, String keyLabel, String orgId,
      int chunkSize) {
    Map<String, Object> start = req("key_label", keyLabel);
    if (orgId != null) start.put("org_id", orgId);
    return FileSteps.seal(this, start, src, dst, chunkSize);
  }

  public Map<String, Object> protectFile(InputStream src, OutputStream dst, String keyLabel, String orgId) {
    return protectFile(src, dst, keyLabel, orgId, 1024 * 1024);
  }

  /** Opens the sealed object in src (a channel that can seek) into dst; returns the plaintext
   * length. The object's key label must be keyLabel (binding_mismatch otherwise); with
   * expectedFileId (may be null), another file fails with context_mismatch before anything is
   * written. WHOLE_FILE checks every chunk before writing any plaintext; PROGRESSIVE writes each
   * chunk once it is checked, so if this throws, discard what was written. */
  public long openFile(SeekableByteChannel src, OutputStream dst, String keyLabel, FileVerificationMode mode,
      String expectedFileId) {
    return FileSteps.open(this, req("key_label", keyLabel), src, dst, mode, expectedFileId);
  }

  /** {@link #openFile(SeekableByteChannel, OutputStream, String, FileVerificationMode, String)}
   * in WHOLE_FILE mode, without an expected file id. */
  public long openFile(SeekableByteChannel src, OutputStream dst, String keyLabel) {
    return openFile(src, dst, keyLabel, FileVerificationMode.WHOLE_FILE, null);
  }

  /** Writes length plaintext bytes from offset of the sealed object in src to dst, reading only
   * the chunks that hold them; returns the number of bytes written. expectedFileId may be null. */
  public long openFileRange(SeekableByteChannel src, long offset, long length, OutputStream dst, String keyLabel,
      String expectedFileId) {
    return FileSteps.range(this, req("key_label", keyLabel), src, offset, length, dst, expectedFileId);
  }

  /** Blind indexes to search a column for value, one per usable key version. */
  public List<String> blindIndexQuery(String table, String column, String value, String orgId) {
    Object r = call("blind_index_query", req("table", table, "column", column, "value", value, "org_id", orgId))
        .get("blind_indexes");
    List<String> out = new ArrayList<>();
    if (r instanceof List<?> l) for (Object o : l) out.add(str(o));
    return out;
  }

  /** Mode C: encrypts with the data subject's key and signs with the purpose key version. */
  public Map<String, Object> protectSubjectField(String table, String column, List<String> recordPk, byte[] plaintext,
      String dataSubjectId, String orgId, Long rowVersion) {
    return call("protect_subject_field", req("table", table, "column", column, "record_pk", recordPk,
        "row_version", rowVersion, "org_id", orgId, "data_subject_id", dataSubjectId,
        "plaintext_b64", b64(plaintext)));
  }

  /** Mode C: verifies, then unwraps the subject key and decrypts. Fails with
   * {@code key_not_found} once the data subject's key for the label is erased. */
  public byte[] openSubjectField(String table, String column, List<String> recordPk, Map<String, ?> value,
      String dataSubjectId, Long rowVersion) {
    return unb64(call("open_subject_field", req("table", table, "column", column, "record_pk", recordPk,
        "row_version", rowVersion, "value", value, "data_subject_id", dataSubjectId)).get("plaintext_b64"));
  }

  /** Options of {@link #sealWire}; every field may be null. */
  public record WireOptions(String counterpartyId, String internalReceiverOrgId, String messageId, String endpoint,
      String sessionId, Long streamId, Long sequence) {
    public static final WireOptions NONE = new WireOptions(null, null, null, null, null, null, null);
  }

  /** Seals an outbound message under the channel policy; returns the envelope JSON text. */
  public String sealWire(String channel, String orgId, byte[] payload, WireOptions o) {
    WireOptions w = o == null ? WireOptions.NONE : o;
    return str(call("seal_wire", req("channel", channel, "org_id", orgId, "counterparty_id", w.counterpartyId(),
        "internal_receiver_org_id", w.internalReceiverOrgId(), "message_id", w.messageId(),
        "endpoint", w.endpoint(), "session_id", w.sessionId(),
        "stream_id", w.streamId() == null ? null : w.streamId().toString(),
        "sequence", w.sequence() == null ? null : w.sequence().toString(),
        "payload_b64", b64(payload))).get("envelope"));
  }

  /** An opened inbound message. */
  public record OpenedWire(String senderOrgId, String messageId, String sequence, byte[] payload,
      Map<String, Object> answer) {}

  /** Opens an inbound envelope. Replay state is recorded only on success. */
  public OpenedWire openWire(String envelope, String channel, String orgId, String endpoint) {
    Map<String, Object> r = call("open_wire", req("envelope", envelope, "channel", channel, "org_id", orgId,
        "endpoint", endpoint));
    return new OpenedWire(str(r.get("sender_org_id")), str(r.get("message_id")), str(r.get("sequence")),
        unb64(r.get("payload_b64")), r);
  }

  /**
   * This organization's public keys of a key version, to give to partners. Each key carries its
   * "fingerprint" (SHA-256, 64 lowercase hex characters) to read to them over a second channel.
   */
  public Map<String, Object> publicKeys(String keyLabel, long keyVersion, String orgId) {
    return call("public_keys", req("org_id", orgId, "key_label", keyLabel, "key_version", keyVersion));
  }

  /** Drops cached records and keys of a counterparty. */
  public void invalidateCounterparty(String counterpartyId) {
    call("invalidate_counterparty", req("counterparty_id", counterpartyId));
  }

  /** Drops every cached wire record and key. */
  public void clearWireCache() {
    call("clear_wire_cache", req());
  }

  /** Drops cached keys at once: every key when keyLabel is null, otherwise every version of the
   * label (of one organization when orgId is not null). Call it when your queue or notification
   * says a key was revoked, disabled or destroyed; the next use reloads the key and checks its
   * status. */
  public void invalidateKeys(String keyLabel, String orgId) {
    call("invalidate_keys", req("key_label", keyLabel, "org_id", orgId));
  }

  /** Failures since the engine opened: {@code since_datetime_epoch} (microseconds), {@code failures}, {@code by_reason}
   * and {@code by_operation}. Read them on your own schedule and export them to your monitoring. */
  public Map<String, Object> securityCounts() {
    return call("security_counts", req());
  }

  /** One batch of a rotation job: {@code rotated}, {@code failed}, {@code next_after} and
   * {@code done}. layout says where the values are: {@code {"kind": "inline", "table",
   * "pk_columns", "fields": [{"column", "searchable"}]}} for columns in the business table, or
   * {@code {"kind": "sidecar", "table"}} for an envelope table. */
  public Map<String, Object> rotateBatch(Map<String, ?> layout, String table, String column, long targetVersion, String orgId,
      List<String> after, int limit, String targetEnvPrefix) {
    return call("rotate_batch", req("layout", layout, "target_env_prefix", targetEnvPrefix, "table", table,
        "column", column, "org_id", orgId, "target_version", targetVersion, "after", after, "limit", limit));
  }

  /** One batch of the validation before cut-over: {@code report} and, on the last batch,
   * {@code checks} for {@link Provisioning#recordChecks}. Pass back the previous report. */
  public Map<String, Object> validateBatch(Map<String, ?> layout, String table, String column, long targetVersion,
      Object report, String orgId, List<String> after, int limit, String targetEnvPrefix) {
    return call("validate_batch", req("layout", layout, "target_env_prefix", targetEnvPrefix, "table", table,
        "column", column, "org_id", orgId, "target_version", targetVersion, "after", after, "limit", limit,
        "report", report));
  }

  /** Counts a Mode C column's values by stored format, through the whole column:
   * {@code committed}, {@code uncommitted} and {@code unverifiable}. Only signatures are checked.
   * layout as in {@link #rotateBatch}. */
  public Map<String, Object> countSubjectValues(Map<String, ?> layout, String table, String column, String orgId, int limit) {
    long committed = 0;
    long uncommitted = 0;
    List<Object> unverifiable = new ArrayList<>();
    Object after = null;
    while (true) {
      Map<String, Object> page = call("count_subject_values", req("layout", layout, "table", table,
          "column", column, "org_id", orgId, "after", after, "limit", limit));
      committed += num(page.get("committed"));
      uncommitted += num(page.get("uncommitted"));
      if (page.get("unverifiable") instanceof List<?> l) unverifiable.addAll(l);
      if (Boolean.TRUE.equals(page.get("done"))) {
        return req("committed", committed, "uncommitted", uncommitted, "unverifiable", unverifiable);
      }
      after = page.get("next_after");
    }
  }
}
