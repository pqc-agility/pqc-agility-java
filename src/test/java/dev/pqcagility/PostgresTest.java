package dev.pqcagility;

import static dev.pqcagility.TestSupport.map;
import static dev.pqcagility.TestSupport.reason;
import static dev.pqcagility.TestSupport.uuid7;
import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.junit.jupiter.api.io.TempDir;

/**
 * Provisioning, the engine and erasure end to end against PostgreSQL, each under its own role.
 * Runs with PQCA_TEST_PG_HOST and PQCA_TEST_PG_PORT (a disposable PostgreSQL 19 loaded as in the
 * Rust repository's postgres CI job); build.gradle.kts sets the roles' PQCA_JAVA_* variables.
 */
@EnabledIfEnvironmentVariable(named = "PQCA_JAVA_RT_HOST", matches = ".+")
class PostgresTest {
  static final String POL = "PQCA_JAVA_POL";
  static final String PROV = "PQCA_JAVA_PROV";
  static final String RT = "PQCA_JAVA_RT";
  static final String ERA = "PQCA_JAVA_ERA";

  static Actor actor() {
    return new Actor(uuid7(), uuid7(), "JAVA-1");
  }

  /** An erasure configuration that allows simulated dates: for tests that move time forward only. */
  static Map<String, Object> simulating(String prefix) {
    Map<String, Object> c = config(prefix);
    c.put("erasure", Map.of("allow_simulated_dates", true));
    return c;
  }

  static Map<String, Object> config(String prefix) {
    Map<String, Object> crypto = map("backend", "auto", "core_providers", List.of("aws-lc", "rustcrypto"));
    return map("config_version", 1, "profile", "development", "crypto", crypto, "io", "rust",
        "database", map("kind", "postgresql", "env_prefix", prefix),
        "secrets", map("kind", "dev_database", "schema", "security_keys_dev"));
  }

  @SuppressWarnings("unchecked")
  static Map<String, Object> engineConfig(String service, List<String> required) {
    Map<String, Object> c = config(RT);
    c.put("service_name", service);
    if (required != null) ((Map<String, Object>) c.get("crypto")).put("required_algorithms", required);
    return c;
  }

  @Test
  void provisionProtectSearchOpen(@TempDir Path dir) throws Exception {
    String org = uuid7();
    String service = "java-" + uuid7().substring(24);
    try (Provisioning admin = new Provisioning(config(POL))) {
      admin.assignProfile("NIST_FIPS", "2026-01-01", actor(), org);
    }
    Map<String, Object> key;
    try (Provisioning prov = new Provisioning(config(PROV))) {
      Map<String, Object> b = prov.addKeyVersion("java-contact", actor(),
          new Provisioning.KeyOptions(org, null, null, "ML-DSA-65", "HMAC-SHA512", false));
      assertEquals(List.of(org, "java-contact", 1L), List.of(b.get("org_id"), b.get("key_label"), b.get("key_version")));
      reason("policy_refused", () -> prov.addKeyVersion("java-weak", actor(),
          new Provisioning.KeyOptions(org, null, null, "SLH-DSA-SHA2-128s", null, false)));
      prov.upsertFieldPolicy(actor(), map("service_name", service, "table_name", "customers", "column_name", "email",
          "classification", "sensitive_searchable", "key_label", "java-contact", "blind_index_mode", "standalone",
          "normalization_rule", "nfc_trim_lower"));
      assertTrue(prov.verifyAuditChain() >= 2);
      key = prov.generateCheckpointKey();
      assertTrue(((String) key.get("signer_key_id")).startsWith("sha256:"));
      Map<String, Object> bom = prov.exportCbom(false, false);
      assertEquals(List.of("CycloneDX", "1.6"), List.of(bom.get("bomFormat"), bom.get("specVersion")));
      List<Object> names = new ArrayList<>();
      for (Object c : (List<?>) bom.get("components")) names.add(((Map<?, ?>) c).get("name"));
      assertTrue(names.contains("java-contact v1 (encryption)"), names.toString());
      assertFalse(Json.write(bom).contains(org));
      assertTrue(Json.write(prov.exportCbom(true, false)).contains(org));
    }

    // Signed checkpoints, by the policy administration role only.
    Path path = dir.resolve("checkpoint-key.json");
    Files.writeString(path, (String) key.get("key_file"));
    try {
      Files.setPosixFilePermissions(path, PosixFilePermissions.fromString("rw-------"));
    } catch (UnsupportedOperationException | IOException e) {
      // Windows: the temporary folder is the user's own.
    }
    Map<String, Object> signed = map("signer", map("kind", "key_file", "path", path.toString()),
        "trusted_keys", map((String) key.get("signer_key_id"), key.get("public_key_b64")));
    Map<String, Object> polSigned = config(POL);
    polSigned.put("audit_checkpoints", signed);
    try (Provisioning admin = new Provisioning(polSigned)) {
      Map<String, Object> cp = admin.writeCheckpoint();
      assertEquals(key.get("signer_key_id"), cp.get("signer_key_id"));
      assertTrue(admin.checkpoints().stream().anyMatch(c -> Json.write(c).equals(Json.write(cp))));
      assertTrue(admin.verifyAuditChainWith(List.of(cp), false) >= 2);
      // The whole report: what the checkpoints covered, and the stored ones without a copy.
      List<String> others = admin.checkpoints().stream().map(c -> (String) ((Map<?, ?>) c).get("checkpoint_id"))
          .filter(id -> !id.equals(cp.get("checkpoint_id"))).toList();
      Provisioning.CheckedAuditChain audit = admin.verifyAuditChainReport(List.of(cp), false, new CheckpointRule(1, 0));
      assertEquals(new Provisioning.CheckedAuditChain(audit.events(), 1, (Long) cp.get("event_count"), List.of(),
          others), audit);
      assertTrue(audit.events() >= (Long) cp.get("event_count"));
      // Integers in the JSON form (0.2.0), under last_event_id.
      long events = (Long) cp.get("event_count");
      assertNotNull(cp.get("last_event_id"));
      Map<String, Object> forged = new LinkedHashMap<>(cp);
      forged.put("event_count", events + 1);
      assertThrows(PqcaException.class, () -> admin.verifyAuditChainWith(List.of(forged), false));
      // The coverage rule: the checkpoint covers its events, not more.
      assertTrue(admin.verifyAuditChainWith(List.of(cp), false, new CheckpointRule(1, events)) >= 2);
      reason("store_data_invalid", () -> admin.verifyAuditChainWith(List.of(cp), false, new CheckpointRule(2, 0)));
      reason("store_data_invalid",
          () -> admin.verifyAuditChainWith(List.of(cp), false, new CheckpointRule(0, events + 1)));
      reason("invalid_request", () -> new CheckpointRule(-1, 0));
      // The field name before 0.2.0 is refused.
      Map<String, Object> old = new LinkedHashMap<>(cp);
      old.put("last_audit_event_id", old.remove("last_event_id"));
      reason("invalid_request", () -> admin.verifyAuditChainWith(List.of(old), false));
    }
    Map<String, Object> provSigned = config(PROV);
    provSigned.put("audit_checkpoints", signed);
    try (Provisioning prov = new Provisioning(provSigned)) {
      assertThrows(PqcaException.class, prov::writeCheckpoint);
    }
    // The same signer serves the erasure event chain, under the erasure operator's role.
    Map<String, Object> eraSigned = config(ERA);
    eraSigned.put("audit_checkpoints", signed);
    try (Erasure erasure = new Erasure(eraSigned)) {
      Erasure.EventChainReport report = erasure.verifyEventChain();
      Map<String, Object> cp = erasure.writeErasureCheckpoint();
      assertEquals("data_subject_erasure_events", cp.get("chain_name"));
      assertEquals(report.events(), cp.get("event_count"));
      assertTrue(erasure.erasureCheckpoints().stream().anyMatch(c -> Json.write(c).equals(Json.write(cp))));
      // Stored checkpoints too: those of other runs in a shared database are under keys not trusted here, and are
      // refused.
      List<Object> stored = erasure.erasureCheckpoints();
      if (stored.stream().allMatch(c -> key.get("signer_key_id").equals(((Map<?, ?>) c).get("signer_key_id")))) {
        // The kept copy and its stored row are one checkpoint.
        assertEquals(new Erasure.CheckedEventChain(report, stored.size(), report.events(), List.of(), List.of()),
            erasure.verifyEventChainWithCheckpoints(List.of(cp), true, report));
      } else {
        assertThrows(PqcaException.class, () -> erasure.verifyEventChainWithCheckpoints(List.of(cp), true));
      }
      // Copies without the stored rows: the report names the stored checkpoints not among them.
      List<String> missing = stored.stream().map(c -> (String) ((Map<?, ?>) c).get("checkpoint_id"))
          .filter(id -> !id.equals(cp.get("checkpoint_id"))).toList();
      assertEquals(new Erasure.CheckedEventChain(report, 1, report.events(), List.of(), missing),
          erasure.verifyEventChainWithCheckpoints(List.of(cp), false, report));
      reason("store_data_invalid",
          () -> erasure.verifyEventChainWithCheckpoints(List.of(cp), false, new CheckpointRule(2, 0)));
      // The replay checks the chain against the checkpoints first, with the same rule.
      long since = java.time.temporal.ChronoUnit.MICROS.between(java.time.Instant.EPOCH, java.time.Instant.now())
          - 60_000_000L;
      assertNotNull(erasure.replayErasureEvents(since, actor(), List.of(cp), false, new CheckpointRule(1, 0)));
      reason("store_data_invalid",
          () -> erasure.replayErasureEvents(since, actor(), List.of(cp), false, new CheckpointRule(2, 0)));
      Map<String, Object> past = new LinkedHashMap<>(cp);
      past.put("event_count", report.events() + 1);
      assertThrows(PqcaException.class, () -> erasure.verifyEventChainWithCheckpoints(List.of(past), false));
      reason("invalid_request", () -> erasure.verifyEventChainWithCheckpoints(null, false));
      reason("invalid_request",
          () -> erasure.verifyEventChainWithCheckpoints(List.of(cp), false, (Erasure.EventChainReport) null));
      // No checkpoint to check is refused, never passed as checked.
      reason("invalid_request", () -> erasure.verifyEventChainWithCheckpoints(List.of(), false));
    }

    Engine engine = new Engine(engineConfig(service, List.of("AES-256-CTR", "ML-DSA-65", "HMAC-SHA512")));
    String row = uuid7();
    Map<String, Object> stored = engine.protectField("customers", "email", List.of(row),
        "Alice@Example.com".getBytes(UTF_8), org, null);
    assertEquals("java-contact", stored.get("key_label"));
    assertNotNull(stored.get("blind_index"));
    assertTrue(engine.blindIndexQuery("customers", "email", "  ALICE@example.COM ", org).contains(stored.get("blind_index")));
    assertArrayEquals("Alice@Example.com".getBytes(UTF_8), engine.openField("customers", "email", List.of(row), stored));
    // Through the typed method: the layout reaches the core as an object (the core refuses a
    // column that is not per data subject, rather than a malformed request).
    reason("policy_not_supported", () -> engine.countSubjectValues(
        map("kind", "sidecar", "table", "crypto_envelopes"), "customers", "email", org, 1000));
    // The core reads the layout and looks the table up (an object; a string would be refused as
    // invalid_request before that).
    PqcaException layout = assertThrows(PqcaException.class, () -> engine.rotateBatch(
        map("kind", "inline", "table", "no_such_table", "pk_columns", List.of("id"),
            "fields", List.of(map("column", "email", "searchable", true))),
        "no_such_table", "email", 2, org, null, 10, null));
    assertEquals("invalid_input", layout.reason());
    assertTrue(layout.getMessage().contains("no_such_table"), layout.getMessage());
    assertThrows(PqcaException.class, () -> engine.openField("customers", "email", List.of(uuid7()), stored));
    String sig = (String) stored.get("signature");
    Map<String, Object> tampered = new LinkedHashMap<>(stored);
    tampered.put("signature", sig.substring(0, sig.length() - 2) + (sig.endsWith("AA") ? "BB" : "AA"));
    PqcaException t = assertThrows(PqcaException.class, () -> engine.openField("customers", "email", List.of(row), tampered));
    assertFalse(t.getMessage().contains("Alice"));
    reason("unsupported", () -> engine.call("no_such_operation", Map.of()));
    // Failures are counted for monitoring (an unknown operation is not an engine failure).
    Map<String, Object> counts = engine.securityCounts();
    @SuppressWarnings("unchecked")
    Map<String, Object> byOperation = (Map<String, Object>) counts.get("by_operation");
    assertEquals(2L, ((Number) byOperation.get("open_field")).longValue());
    assertEquals(1L, ((Number) byOperation.get("count_subject_values")).longValue());
    assertTrue(((Number) counts.get("failures")).longValue() >= 3, counts.toString());
    // Cached keys dropped at once (one label, then all) reload on the next use.
    engine.invalidateKeys("java-contact", org);
    engine.invalidateKeys(null, null);
    assertArrayEquals("Alice@Example.com".getBytes(UTF_8), engine.openField("customers", "email", List.of(row), stored));
    reason("invalid_request", () -> engine.invalidateKeys(null, org));

    // Files by key label: the engine resolves the keys and makes the file_id.
    byte[] document = new byte[3 * 4096 + 7];
    new java.security.SecureRandom().nextBytes(document);
    Path sealedFile = dir.resolve("sealed");
    Map<String, Object> info;
    try (java.io.OutputStream out = Files.newOutputStream(sealedFile)) {
      info = engine.protectFile(new java.io.ByteArrayInputStream(document), out, "java-contact", org, 4096);
    }
    String fileId = (String) info.get("file_id");
    assertEquals("4", String.valueOf(info.get("chunk_count")));
    assertEquals(String.valueOf(Files.size(sealedFile)), String.valueOf(info.get("object_length")));
    for (FileVerificationMode mode : FileVerificationMode.values()) {
      var plain = new java.io.ByteArrayOutputStream();
      try (var src = java.nio.channels.FileChannel.open(sealedFile)) {
        assertEquals(document.length, engine.openFile(src, plain, "java-contact", mode, fileId));
      }
      assertArrayEquals(document, plain.toByteArray());
    }
    var part = new java.io.ByteArrayOutputStream();
    try (var src = java.nio.channels.FileChannel.open(sealedFile)) {
      assertEquals(20, engine.openFileRange(src, 4090, 20, part, "java-contact", fileId));
    }
    assertArrayEquals(java.util.Arrays.copyOfRange(document, 4090, 4110), part.toByteArray());
    try (var src = java.nio.channels.FileChannel.open(sealedFile)) {
      reason("binding_mismatch", () -> engine.openFile(src, new java.io.ByteArrayOutputStream(), "java-other"));
    }
    try (var src = java.nio.channels.FileChannel.open(sealedFile)) {
      reason("context_mismatch", () -> engine.openFile(src, new java.io.ByteArrayOutputStream(), "java-contact",
          FileVerificationMode.WHOLE_FILE, uuid7()));
    }

    // Many threads share the handle.
    ExecutorService pool = Executors.newFixedThreadPool(16);
    try {
      List<Future<String>> fs = new ArrayList<>();
      for (int i = 0; i < 200; i++) {
        final int n = i;
        fs.add(pool.submit(() -> {
          List<String> pk = List.of(uuid7());
          Map<String, Object> v = engine.protectField("customers", "email", pk, ("u" + n + "@example.com").getBytes(UTF_8), org, null);
          return new String(engine.openField("customers", "email", pk, v), UTF_8);
        }));
      }
      for (int i = 0; i < 200; i++) assertEquals("u" + i + "@example.com", fs.get(i).get());
    } finally {
      pool.shutdown();
    }

    engine.close();
    reason("closed", () -> engine.protectField("customers", "email", List.of("x"), "x".getBytes(UTF_8)));
  }

  @Test
  void transitionActionsListedMovedByThePolicyRoleRefusedForProvisioning() {
    String org = uuid7();
    try (Provisioning admin = new Provisioning(config(POL)); Provisioning prov = new Provisioning(config(PROV))) {
      admin.assignProfile("NIST_FIPS", "2026-01-01", actor(), org);
      prov.addKeyVersion("java-pre-hybrid", actor(), new Provisioning.KeyOptions(org, null, null, null, null, false));
      admin.assignProfile("EU_BSI_HYBRID", "2026-12-01", actor(), org);
      Map<String, Object> report = admin.evaluatePolicy("2026-12-25", actor());
      assertEquals(0L, report.get("closed"));
      List<Object> mine = admin.listActions(null, org, "java-pre-hybrid", null, 100);
      assertFalse(mine.isEmpty(), report.toString());
      for (Object a : mine) {
        assertEquals("proposed", ((Map<?, ?>) a).get("state"));
        assertEquals(1L, ((Map<?, ?>) a).get("key_version"));
      }
      assertEquals(mine.subList(0, 1), admin.listActions(null, org, "java-pre-hybrid", null, 1));
      String first = (String) ((Map<?, ?>) mine.get(0)).get("action_id");
      admin.setActionState(first, "approved", "rotate to a hybrid", actor());
      List<Object> approved = admin.listActions(List.of("approved"), org, "java-pre-hybrid", null, 100);
      assertEquals(1, approved.size());
      assertEquals(first, ((Map<?, ?>) approved.get(0)).get("action_id"));
      assertEquals("rotate to a hybrid", ((Map<?, ?>) approved.get(0)).get("state_reason"));
      reason("transition_not_allowed", () -> admin.setActionState(first, "proposed", "undo", actor()));
      reason("invalid_request", () -> admin.listActions(null, null, null, null, 0));
      assertEquals(mine.size(), prov.listActions(List.of("proposed", "approved"), org, "java-pre-hybrid", null, 100).size());
      reason("store_refused", () -> prov.setActionState(first, "done", "rotated", actor()));
    }
  }

  @Test
  void modeCAndMessagesBetweenTwoOrganizations() {
    String sender = uuid7();
    String receiver = uuid7();
    String service = "java-w-" + uuid7().substring(24);
    try (Provisioning admin = new Provisioning(config(POL))) {
      for (String org : List.of(sender, receiver)) admin.assignProfile("NIST_FIPS", "2026-01-01", actor(), org);
    }
    try (Provisioning prov = new Provisioning(config(PROV))) {
      prov.addKeyVersion("java-subj", actor(), new Provisioning.KeyOptions(sender, null, null, null, null, true));
      prov.upsertFieldPolicy(actor(), map("service_name", service, "table_name", "patients", "column_name", "diagnosis",
          "classification", "sensitive", "key_label", "java-subj", "data_subject_scope", true));
      prov.addKeyVersion("java-out", actor(), new Provisioning.KeyOptions(sender, null, null, null, null, false));
      prov.addKeyVersion("java-in", actor(), new Provisioning.KeyOptions(receiver, null, "ML-KEM-768", null, null, false));
    }
    Map<String, Object> signPub;
    Map<String, Object> kemPub;
    try (Engine engine = new Engine(engineConfig(service, null))) {
      List<String> row = List.of(uuid7());
      String subject = uuid7();
      Map<String, Object> v = engine.protectSubjectField("patients", "diagnosis", row, "flu".getBytes(UTF_8), subject,
          sender, null);
      assertArrayEquals("flu".getBytes(UTF_8), engine.openSubjectField("patients", "diagnosis", row, v, subject, null));
      assertThrows(PqcaException.class, () -> engine.openSubjectField("patients", "diagnosis", row, v, uuid7(), null));
      signPub = engine.publicKeys("java-out", 1, sender);
      kemPub = engine.publicKeys("java-in", 1, receiver);
      assertNotNull(signPub.get("signature"));
      assertEquals("ML-KEM-768", ((Map<?, ?>) kemPub.get("encryption")).get("kem_algorithm"));
    }
    String toReceiver;
    try (Provisioning prov = new Provisioning(config(PROV))) {
      toReceiver = prov.registerCounterparty(receiver, "Receiver Bank", actor(), sender);
      prov.importCounterpartyKeys(toReceiver, "java-in", 1, actor(), kemPub.get("encryption"), null);
      prov.upsertWireChannelPolicy(actor(), map("org_id", sender, "counterparty_id", toReceiver, "channel", "b2b",
          "direction", "outbound", "signer_key_label", "java-out", "recipient_key_label", "java-in",
          "replay_window_seconds", 300));
      String fromSender = prov.registerCounterparty(sender, "Sender Bank", actor(), receiver);
      prov.importCounterpartyKeys(fromSender, "java-out", 1, actor(), null, signPub.get("signature"));
      prov.upsertWireChannelPolicy(actor(), map("org_id", receiver, "counterparty_id", fromSender, "channel", "b2b",
          "direction", "inbound", "signer_key_label", "java-out", "recipient_key_label", "java-in",
          "replay_window_seconds", 300));
    }
    try (Engine engine = new Engine(engineConfig(service, null))) {
      String messageId = uuid7();
      byte[] payload = "{\"amount\":\"10.00\"}".getBytes(UTF_8);
      String env = engine.sealWire("b2b", sender, payload,
          new Engine.WireOptions(toReceiver, null, messageId, "POST /v1/payments", null, null, null));
      Engine.OpenedWire opened = engine.openWire(env, "b2b", receiver, "POST /v1/payments");
      assertArrayEquals(payload, opened.payload());
      assertEquals(List.of(sender, messageId), List.of(opened.senderOrgId(), opened.messageId()));
      reason("replay_detected", () -> engine.openWire(env, "b2b", receiver, "POST /v1/payments"));
      reason("context_mismatch", () -> engine.openWire(env, "b2b", receiver, "POST /v1/refunds"));
    }
  }

  @Test
  void deferredErasureIsReportedByProcessDue() {
    String org = uuid7();
    String service = "java-" + uuid7().substring(24);
    try (Provisioning admin = new Provisioning(config(POL))) {
      admin.assignProfile("NIST_FIPS", "2026-01-01", actor(), org);
    }
    try (Provisioning prov = new Provisioning(config(PROV))) {
      prov.addKeyVersion("java-erase", actor(), new Provisioning.KeyOptions(org, null, null, null, null, true));
      prov.upsertFieldPolicy(actor(), map("service_name", service, "table_name", "patients", "column_name", "notes",
          "classification", "sensitive", "key_label", "java-erase", "data_subject_scope", true));
    }
    String subject = uuid7();
    List<String> row = List.of(uuid7());
    Map<String, Object> v;
    try (Engine engine = new Engine(engineConfig(service, null))) {
      v = engine.protectSubjectField("patients", "notes", row, "note".getBytes(UTF_8), subject, org, null);
    }
    String requestId;
    long since = java.time.temporal.ChronoUnit.MICROS.between(java.time.Instant.EPOCH, java.time.Instant.now());
    try (Erasure erasure = new Erasure(simulating(ERA))) {
      erasure.setRetention(subject, "contract", actor(), org, "java-erase", "2030-01-01", null, null);
      Map<String, Object> d = erasure.requestErasure(subject, "java-erase", "REQ-JAVA-1", "2026-12-28", actor(), org);
      assertEquals(false, d.get("completed"));
      requestId = (String) d.get("request_id");
      reason("invalid_request", () -> erasure.processDue("2030-01-01", actor(), 100)); // after the clock's date
      List<Map<String, Object>> none = erasure.processDue("2030-01-01", actor(), 100, true);
      assertTrue(none.stream().noneMatch(e -> subject.equals(e.get("data_subject_id"))), "the last retained day is kept");
      List<Map<String, Object>> erased = erasure.processDue("2030-01-02", actor(), 100, true);
      List<Map<String, Object>> mine = erased.stream().filter(e -> subject.equals(e.get("data_subject_id"))).toList();
      assertEquals(1, mine.size());
      assertEquals(Map.of("request_id", requestId, "org_id", org, "data_subject_id", subject, "key_label", "java-erase"),
          mine.get(0));
      // Two holds on one subject: each has its own record; releasing one leaves the other.
      Erasure.LegalHold h1 = erasure.setLegalHold(subject, "Litigation hold LH-1", actor(), org);
      Erasure.LegalHold h2 = erasure.setLegalHold(subject, "Regulator hold RH-1", actor(), org);
      assertNotEquals(h1.legalHoldId(), h2.legalHoldId());
      assertEquals(new Erasure.HoldRelease(1, 0), erasure.releaseLegalHold(subject, h1.legalHoldId(), actor(), org));
      // A null or empty hold id or label is refused, never read as "all".
      for (String bad : new String[] {null, ""}) {
        assertEquals("invalid_request", assertThrows(PqcaException.class,
            () -> erasure.releaseLegalHold(subject, bad, actor(), org)).reason());
        assertEquals("invalid_request", assertThrows(PqcaException.class,
            () -> erasure.requestErasure(subject, bad, "REQ-JAVA-N", "2026-12-30", actor(), org)).reason());
      }
      assertEquals(1, erasure.releaseAllLegalHolds(subject, actor(), org).holdsReleased());
      Erasure.EventChainReport chain = erasure.verifyEventChain();
      assertTrue(chain.events() >= 7, chain.toString());
      assertEquals(0, chain.unchainedBeforeUpgrade());
      assertTrue(chain.lastRowHash().matches("[0-9a-f]{64}"), chain.toString());
      assertNotNull(chain.lastErasureEventId());
      // A report kept from an earlier verification is checked against the chain.
      assertEquals(chain, erasure.verifyEventChainWith(chain));
      assertThrows(PqcaException.class, () -> erasure.verifyEventChainWith(new Erasure.EventChainReport(
          chain.events() + 1, 0, chain.lastRowHash(), null)));
      // A missing earlier report is refused, never read as "no earlier report".
      reason("invalid_request", () -> erasure.verifyEventChainWith(null));
      // Replay checks the chain first; the counts cover the whole database.
      Erasure.ReplayReport replay = erasure.replayErasureEvents(since, actor());
      assertTrue(replay.keysDeleted() >= 0 && replay.holdChanges() >= 0, replay.toString());
      // A time in milliseconds (as before 0.2.0), or in the future, is refused.
      for (long bad : new long[] {since / 1000, since + 3_600_000_000L}) {
        reason("invalid_request", () -> erasure.replayErasureEvents(bad, actor()));
      }
      // A retention rule of one label needs the label; the subject-wide rule has its own method.
      erasure.setRetention(subject, "java-subject", actor(), org, null, "2030-01-01", null, null);
      reason("invalid_request", () -> erasure.releaseRetention(subject, null, "java-subject", actor(), org));
      assertEquals(0, erasure.releaseRetention(subject, "java-none", "java-subject", actor(), org));
      assertEquals(1, erasure.releaseSubjectRetention(subject, "java-subject", actor(), org));
    }
    try (Engine engine = new Engine(engineConfig(service, null))) {
      reason("key_not_found", () -> engine.openSubjectField("patients", "notes", row, v, subject, null));
    }
  }

  /**
   * Erasure end to end: one label now; every label, with one kept by a retention rule until the
   * daily job erases it; erased values no longer open, kept ones do; a reinstated label takes new values.
   */
  @Test
  void erasureOfSubjectFields() {
    String org = uuid7();
    String service = "java-e-" + uuid7().substring(24);
    try (Provisioning admin = new Provisioning(config(POL))) {
      admin.assignProfile("NIST_FIPS", "2026-01-01", actor(), org);
    }
    try (Provisioning prov = new Provisioning(config(PROV))) {
      for (String[] lc : new String[][] {{"java-contact-c", "email"}, {"java-kyc-c", "tax_id"}}) {
        prov.addKeyVersion(lc[0], actor(), new Provisioning.KeyOptions(org, null, null, null, null, true));
        prov.upsertFieldPolicy(actor(), map("service_name", service, "table_name", "people", "column_name", lc[1],
            "classification", "sensitive", "key_label", lc[0], "data_subject_scope", true));
      }
    }
    String subject = uuid7();
    List<String> row = List.of(uuid7());
    try (Engine engine = new Engine(engineConfig(service, null)); Erasure erasure = new Erasure(config(ERA));
        Erasure simulated = new Erasure(simulating(ERA))) {
      Map<String, Object> email = engine.protectSubjectField("people", "email", row, "a@example.com".getBytes(UTF_8),
          subject, org, null);
      Map<String, Object> taxId = engine.protectSubjectField("people", "tax_id", row, "ABCDE1234F".getBytes(UTF_8),
          subject, org, null);
      erasure.setRetention(subject, "AML record keeping", actor(), org, "java-kyc-c", "2031-12-31", null, null);

      Map<String, Object> one = erasure.requestErasure(subject, "java-contact-c", "JAVA-DSR-1", "2026-12-31", actor(), org);
      assertEquals(List.of(List.of("java-contact-c"), List.of(), true),
          List.of(one.get("erased"), one.get("deferred"), one.get("completed")));
      reason("key_not_found", () -> engine.openSubjectField("people", "email", row, email, subject, null));
      assertArrayEquals("ABCDE1234F".getBytes(UTF_8), engine.openSubjectField("people", "tax_id", row, taxId, subject, null));

      Map<String, Object> every = erasure.requestErasureAllLabels(subject, "JAVA-DSR-2", "2026-12-31", actor(), org);
      assertEquals(List.of(), every.get("erased"));
      List<List<Object>> deferred = new ArrayList<>();
      for (Object d : (List<?>) every.get("deferred")) {
        Map<?, ?> m = (Map<?, ?>) d;
        deferred.add(List.of(m.get("key_label"), m.get("until"), m.get("legal_hold")));
      }
      assertEquals(List.of(List.of("java-kyc-c", "2031-12-31", false)), deferred);
      assertEquals(false, every.get("completed"));

      // The daily job (it serves every request in the database): nothing of this subject while the
      // rule runs; the tax ID once it has ended.
      // A day after the clock's date is refused unless the caller moves time forward on purpose: it
      // would erase the tax ID five years early.
      reason("invalid_request", () -> erasure.processDue("2032-01-01", actor(), 100));
      reason("invalid_request",
          () -> erasure.requestErasureAllLabels(subject, "JAVA-DSR-3", "2032-01-01", actor(), org));
      assertArrayEquals("ABCDE1234F".getBytes(UTF_8), engine.openSubjectField("people", "tax_id", row, taxId, subject, null));
      // A simulated date needs erasure.allow_simulated_dates (tests only), a boolean.
      PqcaException notAllowed = reason("invalid_request", () -> erasure.processDue("2032-01-01", actor(), 100, true));
      assertTrue(notAllowed.getMessage().contains("erasure.allow_simulated_dates"), notAllowed.getMessage());
      Map<String, Object> notBoolean = new LinkedHashMap<>(config(ERA));
      notBoolean.put("erasure", Map.of("allow_simulated_dates", "true"));
      reason("invalid_config", () -> new Erasure(notBoolean).close());

      // Today in the library's time zone (none configured: the UTC date), and the job without a date. A named zone
      // (UTC+14 here) moves today and makes the refusal exact; an abbreviation is refused when the service starts.
      java.time.LocalDate utc = java.time.LocalDate.now(java.time.ZoneOffset.UTC);
      assertTrue(List.of(utc.toString(), utc.minusDays(1).toString()).contains(erasure.today()));
      assertEquals(null, erasure.timeZone());
      assertNotNull(erasure.processDueToday(actor(), 1));
      Map<String, Object> zonedConfig = new LinkedHashMap<>(config(ERA));
      zonedConfig.put("time_zone", "Pacific/Kiritimati");
      try (Erasure zoned = new Erasure(zonedConfig)) {
        assertEquals("Pacific/Kiritimati", zoned.timeZone());
        java.time.LocalDate local = java.time.LocalDate.parse(zoned.today());
        assertTrue(Math.abs(java.time.temporal.ChronoUnit.DAYS.between(utc, local)) <= 1, local::toString);
        reason("invalid_request", () -> zoned.processDue(local.plusDays(1).toString(), actor(), 1));
      }
      for (String zone : List.of("IST", "+05:30", "asia/kolkata")) {
        Map<String, Object> bad = new LinkedHashMap<>(config(ERA));
        bad.put("time_zone", zone);
        PqcaException e = reason("invalid_config", () -> new Erasure(bad).close());
        assertTrue(e.getMessage().contains("time_zone: "), e.getMessage());
      }
      // The 0.1.0 place of the setting is refused, not ignored.
      Map<String, Object> old = new LinkedHashMap<>(config(ERA));
      old.put("erasure", Map.of("time_zone", "Asia/Kolkata"));
      reason("invalid_config", () -> new Erasure(old).close());
      assertEquals(List.of(), job(simulated, "2031-12-30", subject));
      assertArrayEquals("ABCDE1234F".getBytes(UTF_8), engine.openSubjectField("people", "tax_id", row, taxId, subject, null));
      assertEquals(List.of(Map.of("request_id", every.get("request_id"), "org_id", org, "data_subject_id", subject,
          "key_label", "java-kyc-c")), job(simulated, "2032-01-01", subject));
      reason("key_not_found", () -> engine.openSubjectField("people", "tax_id", row, taxId, subject, null));

      // Reinstated (undoing a mistaken erasure): new values, under a new key.
      assertEquals(1, erasure.reinstate(subject, "java-contact-c", actor(), org));
      Map<String, Object> again = engine.protectSubjectField("people", "email", row, "b@example.com".getBytes(UTF_8),
          subject, org, null);
      assertArrayEquals("b@example.com".getBytes(UTF_8), engine.openSubjectField("people", "email", row, again, subject, null));
      // A value from before the erasure stays refused. The value does not name its subject key, so it
      // is checked against the new key and fails as signature_invalid.
      reason("signature_invalid", () -> engine.openSubjectField("people", "email", row, email, subject, null));
    }
  }

  /** Runs the daily job until it erases nothing more; returns what it erased of the subject. */
  static List<Map<String, Object>> job(Erasure erasure, String today, String subject) {
    List<Map<String, Object>> mine = new ArrayList<>();
    for (int i = 0; i < 50; i++) {
      List<Map<String, Object>> batch = erasure.processDue(today, actor(), 100, true);
      if (batch.isEmpty()) return mine;
      batch.stream().filter(e -> subject.equals(e.get("data_subject_id"))).forEach(mine::add);
    }
    throw new AssertionError("processDue kept erasing");
  }
}
