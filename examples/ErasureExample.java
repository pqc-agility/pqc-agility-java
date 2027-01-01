// Erasure with per-data-subject keys (Mode C): a customer asks to be forgotten.
//
// Each customer's values are protected under their own key, wrapped by a key-encryption key.
// Destroying the customer's key makes every copy of those values unreadable, including copies in
// backups and replicas, without finding and deleting each one.
//
// Retention rules come first: here the marketing email can be erased at once, while the tax ID
// must be kept for anti-money-laundering record keeping until 2031. The erasure request erases
// what it can now and defers the rest; a scheduled job (processDue) completes it later. A legal
// hold keeps every label until it is released.
//
// The erasure service runs under its own database user (PQCA_ERASE). Running services hold
// resolved keys for cache.key_ttl_seconds (default 300), so an erasure takes effect in them within
// that time; this example sets 0 so the effect shows at once.
//
// Run: examples/run.sh erasure (see the README).
import static java.nio.charset.StandardCharsets.UTF_8;

import dev.pqcagility.Actor;
import dev.pqcagility.Engine;
import dev.pqcagility.Erasure;
import dev.pqcagility.Json;
import dev.pqcagility.PqcaException;
import dev.pqcagility.Provisioning;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

public class ErasureExample {
  public static void main(String[] args) throws IOException {
    Map<String, Object> config = config();
    config.put("cache", Map.of("key_ttl_seconds", 0));
    String org = newId();

    // ---- Setup (once): one label per category of personal data, each with a key-encryption key
    try (Provisioning admin = new Provisioning(withDatabase(config, "PQCA_POL"))) {
      admin.assignProfile("NIST_FIPS", "2026-01-01", actor("CHG-1003"), org);
    }
    try (Provisioning provisioning = new Provisioning(withDatabase(config, "PQCA_PROV"))) {
      for (String[] labelAndColumn : new String[][] {{"marketing-pii", "newsletter_email"}, {"kyc-pii", "tax_id"}}) {
        provisioning.addKeyVersion(labelAndColumn[0], actor("CHG-1003"),
            new Provisioning.KeyOptions(org, null, null, "HMAC-SHA512", null,
                true)); // subjectKek: wraps each customer's own key
        provisioning.upsertFieldPolicy(actor("CHG-1003"), Map.of(
            "service_name", "customer-service", "table_name", "customers", "column_name", labelAndColumn[1],
            "classification", "sensitive", "key_label", labelAndColumn[0],
            "data_subject_scope", true)); // one key per customer
      }
    }

    // This example moves time forward to 2032, so its erasure service allows simulated dates. Never
    // set allow_simulated_dates where erasure runs on real data.
    Map<String, Object> simulating = withDatabase(config, "PQCA_ERASE");
    simulating.put("erasure", Map.of("allow_simulated_dates", true));
    try (Engine engine = new Engine(config); Erasure erasure = new Erasure(simulating)) {
      // ---- The application protects the customer's values under the customer's own keys
      String customer = newId(); // the data subject
      Map<String, Object> email = engine.protectSubjectField("customers", "newsletter_email", List.of(customer),
          "alice@example.com".getBytes(UTF_8), customer, org, null);
      Map<String, Object> taxId = engine.protectSubjectField("customers", "tax_id", List.of(customer),
          "ABCDE1234F".getBytes(UTF_8), customer, org, null);

      // ---- A legal hold keeps everything; released, erasure can go ahead
      Erasure.LegalHold hold = erasure.setLegalHold(customer, "Litigation hold LH-12", actor("LH-12"), org);
      Map<String, Object> decision = erasure.requestErasureAllLabels(customer, "DSR-2026-000", "2026-12-22",
          actor("DSR-2026-000"), org);
      System.out.println("legal hold " + hold.legalHoldId() + " on " + hold.keys() + " keys: erased now "
          + Json.write(decision.get("erased")));
      erasure.cancelRequest((String) decision.get("request_id"), "superseded", actor("DSR-2026-000"));
      erasure.releaseLegalHold(customer, hold.legalHoldId(), actor("LH-12"), org);

      // ---- The erasure service: retention first, then the customer's request
      Actor operator = actor("DSR-2026-001");
      erasure.setRetention(customer, "AML record keeping", operator, org, "kyc-pii", "2031-12-31", null, null);
      decision = erasure.requestErasureAllLabels(customer, "DSR-2026-001", "2026-12-22", operator, org);
      System.out.println("erased now: " + Json.write(decision.get("erased")));
      for (Object d : (List<?>) decision.get("deferred")) {
        Map<?, ?> deferred = (Map<?, ?>) d;
        Object until = deferred.get("until");
        System.out.println("kept: " + deferred.get("key_label") + " until " + (until != null ? until : "its retention ends"));
      }

      // The marketing email no longer opens; the tax ID still does.
      String emailNow = opens(engine, customer, "newsletter_email", email);
      System.out.println("newsletter email: " + emailNow);
      if (!emailNow.startsWith("refused")) throw new IllegalStateException("an erased value opened");
      System.out.println("tax ID: " + opens(engine, customer, "tax_id", taxId));

      // In production, a daily job runs processDueToday(...) (today's date in the library's time_zone)
      // over every pending request and reports the labels it erased, so the application can clear
      // their blind indexes. A shared database may hold other pending requests, so this example
      // processes only its own: the same request again, dated the first day after the retention
      // ends, returns the existing request and erases the rest. A request passes today's date
      // (erasure.today()): a later day is refused, as it would erase data early. This example moves
      // time forward to 2032, so it asks for that explicitly.
      Map<String, Object> done = erasure.requestErasureAllLabels(customer, "DSR-2026-001", "2032-01-01", operator, org,
          true);
      System.out.println("erased on 2032-01-01: " + Json.write(done.get("erased")));
      String taxNow = opens(engine, customer, "tax_id", taxId);
      System.out.println("tax ID: " + taxNow);
      if (!taxNow.startsWith("refused")) throw new IllegalStateException("an erased value opened");
    }

    // ---- Evidence: a signed checkpoint of the erasure event chain
    // Every erasure and hold is an event in a hash chain. A checkpoint signs the chain's position with a key the
    // database cannot use, so someone with database access cannot rebuild or shorten the chain unnoticed. In
    // production the signer is a KMS key (audit_checkpoints.signer) and the trusted public keys come from
    // configuration; this example generates a key file for itself.
    Map<String, Object> key;
    try (Provisioning provisioning = new Provisioning(withDatabase(config, "PQCA_PROV"))) {
      key = provisioning.generateCheckpointKey();
    }
    Path keyFile = Files.createTempFile("pqca-checkpoint-key", ".json");
    try {
      Files.writeString(keyFile, (String) key.get("key_file"));
      Map<String, Object> signed = withDatabase(config, "PQCA_ERASE");
      signed.put("audit_checkpoints", Map.of(
          "signer", Map.of("kind", "key_file", "path", keyFile.toString()),
          "trusted_keys", Map.of((String) key.get("signer_key_id"), key.get("public_key_b64"))));
      try (Erasure evidence = new Erasure(signed)) {
        Map<String, Object> checkpoint = evidence.writeErasureCheckpoint(); // keep a copy outside the database
        Erasure.CheckedEventChain checked = evidence.verifyEventChainWithCheckpoints(List.of(checkpoint), false);
        System.out.println("erasure event chain intact: " + checked.report().events() + " events, "
            + checked.checkpointsChecked() + " checkpoint checked");
      }
    } finally {
      Files.deleteIfExists(keyFile);
    }
  }

  /** The value as text, or why it was refused. */
  static String opens(Engine engine, String customer, String column, Map<String, Object> value) {
    try {
      return new String(engine.openSubjectField("customers", column, List.of(customer), value, customer, null), UTF_8);
    } catch (PqcaException e) {
      return "refused (" + e.reason() + ")";
    }
  }

  static Actor actor(String reference) {
    return new Actor(newId(), newId(), reference);
  }

  /** The configuration file: PQCA_CONFIG, or config/development.json next to this file. */
  static Map<String, Object> config() throws IOException {
    String file = System.getenv().getOrDefault("PQCA_CONFIG", "config/development.json");
    return Json.readObject(Files.readString(Path.of(file)));
  }

  /** The same configuration, connecting under another environment prefix (another database user).
   * In a deployment, the provisioning service has its own configuration file. */
  static Map<String, Object> withDatabase(Map<String, Object> config, String prefix) {
    @SuppressWarnings("unchecked")
    Map<String, Object> database = new LinkedHashMap<>((Map<String, Object>) config.get("database"));
    database.put("env_prefix", prefix);
    Map<String, Object> copy = new LinkedHashMap<>(config);
    copy.put("database", database);
    return copy;
  }

  /** A UUIDv7. */
  static String newId() {
    byte[] b = new byte[16];
    RANDOM.nextBytes(b);
    long ms = System.currentTimeMillis();
    for (int i = 0; i < 6; i++) b[i] = (byte) (ms >>> (40 - 8 * i));
    b[6] = (byte) (0x70 | (b[6] & 0x0f));
    b[8] = (byte) (0x80 | (b[8] & 0x3f));
    ByteBuffer buffer = ByteBuffer.wrap(b);
    return new UUID(buffer.getLong(), buffer.getLong()).toString();
  }

  private static final SecureRandom RANDOM = new SecureRandom();
}
