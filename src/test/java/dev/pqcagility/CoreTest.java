package dev.pqcagility;

import static dev.pqcagility.TestSupport.CORE;
import static dev.pqcagility.TestSupport.PROVIDER;
import static dev.pqcagility.TestSupport.b64;
import static dev.pqcagility.TestSupport.fieldKeys;
import static dev.pqcagility.TestSupport.importKeys;
import static dev.pqcagility.TestSupport.map;
import static dev.pqcagility.TestSupport.random;
import static dev.pqcagility.TestSupport.reason;
import static dev.pqcagility.TestSupport.uuid7;
import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.io.SequenceInputStream;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** The sans-I/O core: keys resolved by the application, no database. */
class CoreTest {
  @Test
  void operationsAreReported() {
    try (Core core = new Core(CORE)) {
      Map<String, Object> r = core.call("operations", Map.of());
      assertTrue(((List<?>) r.get("operations")).contains("protect_field"));
      assertTrue(r.get("abi").toString().matches("\\d+\\.\\d+"));
    }
  }

  @Test
  void fieldsBlindIndexesLogFieldsAndReleasingKeys() {
    try (Core core = new Core(CORE)) {
      List<Map<String, Object>> k = fieldKeys("java-core");
      Map<String, Object> bi = map("binding", k.get(0).get("binding"), "status", "active", "algorithm", "HMAC-SHA256",
          "key_b64", b64(random(32)));
      String keys = core.importFieldKeys(k.get(0), k.get(1), List.of(bi));
      List<String> row = List.of(uuid7());
      Map<String, Object> v = core.protectField(keys, "patients", "mrn", row, "MRN-0001".getBytes(UTF_8),
          "mrn-0001", null);
      assertArrayEquals("MRN-0001".getBytes(UTF_8), core.openField(keys, "patients", "mrn", row, v, null));
      List<byte[]> idx = core.blindIndexes(keys, "patients", "mrn", "mrn-0001");
      assertEquals(1, idx.size());
      assertArrayEquals(java.util.Base64.getDecoder().decode((String) v.get("blind_index_b64")), idx.get(0));
      reason("mac_invalid", () -> core.openField(keys, "patients", "mrn", List.of(uuid7()), v, null));
      String logId = uuid7();
      Map<String, Object> lv = core.protectLogField(keys, "api", "email", logId, "a@b.example".getBytes(UTF_8));
      assertArrayEquals("a@b.example".getBytes(UTF_8), core.openLogField(keys, "api", "email", logId, lv));
      assertTrue(core.releaseKeys(keys));
      reason("key_not_found", () -> core.openField(keys, "patients", "mrn", row, v, null));
    }
  }

  @Test
  void providerForm() {
    try (Core core = new Core(PROVIDER)) {
      Core.KeyPair kem = core.generateKey("X25519MLKEM768");
      Core.Encapsulation e = core.kemEncapsulate("X25519MLKEM768", kem.publicKey());
      assertArrayEquals(e.sharedSecret(), core.kemDecapsulate("X25519MLKEM768", kem.privateKey(), e.ciphertext()));
      assertEquals(64, e.sharedSecret().length);
      Core.KeyPair ds = core.generateKey("MLDSA65-Ed25519-SHA512");
      byte[] msg = "message".getBytes(UTF_8);
      byte[] sig = core.sign("MLDSA65-Ed25519-SHA512", ds.privateKey(), msg);
      assertTrue(core.verify("MLDSA65-Ed25519-SHA512", ds.publicKey(), msg, sig));
      assertFalse(core.verify("MLDSA65-Ed25519-SHA512", ds.publicKey(), "other".getBytes(UTF_8), sig));
      assertEquals(64, core.mac("HMAC-SHA512", random(64), "d".getBytes(UTF_8)).length);
      assertTrue(HexFormat.of().formatHex(core.digest("SHA-256", "abc".getBytes(UTF_8))).startsWith("ba7816bf"));
      assertEquals(16, core.randomBytes(16).length);
      reason("algorithm_not_served", () -> core.generateKey("Ed25519"));
    }
  }

  @Test
  void wireEnvelopesAndModeCSubjectFields() {
    try (Core core = new Core(PROVIDER)) {
      String sender = uuid7();
      String receiver = uuid7();
      Core.KeyPair ds = core.generateKey("ML-DSA-65");
      Core.KeyPair kem = core.generateKey("ML-KEM-768");
      Map<String, Object> sb = map("org_id", sender, "key_label", "pay-sign", "key_version", 1);
      Map<String, Object> rb = map("org_id", receiver, "key_label", "pay-in", "key_version", 1);
      Map<String, Object> recipientPub = map("binding", rb, "status", "active", "cipher", "AES-256-CTR", "mode", "kem",
          "algorithm", "ML-KEM-768", "public_key_b64", b64(kem.publicKey()));
      Map<String, Object> recipientPriv = new java.util.LinkedHashMap<>(recipientPub);
      recipientPriv.put("private_key_b64", b64(kem.privateKey()));
      Map<String, Object> signerPub = map("binding", sb, "status", "active", "algorithm", "ML-DSA-65",
          "public_key_b64", b64(ds.publicKey()));
      Map<String, Object> signerPriv = new java.util.LinkedHashMap<>(signerPub);
      signerPriv.put("secret_b64", b64(ds.privateKey()));
      String out = core.importWireKeys(signerPriv, recipientPub);
      String in = core.importWireKeys(signerPub, recipientPriv);
      long now = java.time.temporal.ChronoUnit.MICROS.between(java.time.Instant.EPOCH, java.time.Instant.now());
      Map<String, Object> header = map("channel", "b2b", "sender_org_id", sender, "receiver_org_id", receiver,
          "signer_key_label", "pay-sign", "signer_key_version", 1, "recipient_key_label", "pay-in",
          "recipient_key_version", 1, "message_id", uuid7(), "endpoint", "POST /v1/payments",
          "sent_datetime_epoch", now);
      byte[] payload = "{\"amount\":\"10.00\"}".getBytes(UTF_8);
      String env = core.sealWire(out, header, payload);
      assertEquals("pay-sign", core.parseWire(env).get("signer_key_label"));
      Map<String, Object> opened = core.openWire(in, env, receiver, "b2b", now, 300, false, null,
          "POST /v1/payments");
      assertArrayEquals(payload, (byte[]) opened.get("payload"));
      reason("replay_detected", () -> core.openWire(in, env, receiver, "b2b", now, 300, true, null, null));

      String purpose = importKeys(core, "records");
      byte[] subjectKey = core.generateKey("AES-256-CTR").privateKey();
      List<String> row = List.of(uuid7());
      String subject = uuid7();
      String skId = uuid7();
      Map<String, Object> v = core.protectSubjectField(purpose, "records", "diagnosis", row, subject, skId, subjectKey,
          "flu".getBytes(UTF_8), null);
      String vid = core.verifySubjectField(purpose, "records", "diagnosis", row, subject, skId, v);
      assertArrayEquals("flu".getBytes(UTF_8), core.decryptSubjectField(vid, subjectKey));
      reason("not_verified", () -> core.decryptSubjectField(vid, subjectKey));
      byte[] other = core.generateKey("AES-256-CTR").privateKey();
      String vid2 = core.verifySubjectField(purpose, "records", "diagnosis", row, subject, skId, v);
      reason("subject_key_mismatch", () -> core.decryptSubjectField(vid2, other));
    }
  }

  @Test
  void openFileWithAFileIdRefusesAnotherValidFile(@TempDir Path dir) throws IOException {
    try (Core core = new Core(CORE)) {
      String keys = importKeys(core, "docs");
      String[] ids = {uuid7(), uuid7()};
      for (int i = 0; i < 2; i++) {
        try (OutputStream dst = Files.newOutputStream(dir.resolve("f" + i))) {
          core.sealFile(keys, ids[i], new ByteArrayInputStream(random(5000 + i)), dst, 4096);
        }
      }
      try (FileChannel src = FileChannel.open(dir.resolve("f0"))) {
        assertEquals(5000, core.openFile(keys, src, new ByteArrayOutputStream(), ids[0]));
      }
      ByteArrayOutputStream written = new ByteArrayOutputStream();
      try (FileChannel src = FileChannel.open(dir.resolve("f1"))) {
        PqcaException e = assertThrows(PqcaException.class, () -> core.openFile(keys, src, written, ids[0]));
        assertEquals("context_mismatch", e.reason());
      }
      assertEquals(0, written.size());
    }
  }

  @Test
  void rangesAndWholeFileOrProgressiveOpening(@TempDir Path dir) throws IOException {
    try (Core core = new Core(CORE)) {
      String keys = importKeys(core, "docs");
      byte[] data = random(4096 * 3 + 7);
      String id = uuid7();
      Path sealed = dir.resolve("s");
      try (OutputStream dst = Files.newOutputStream(sealed)) {
        Map<String, Object> info = core.sealFile(keys, id, new ByteArrayInputStream(data), dst, 4096);
        dst.flush();
        assertEquals(String.valueOf(Files.size(sealed)), String.valueOf(info.get("object_length")));
      }
      for (int[] r : new int[][] {{0, 1}, {4090, 20}, {4096, 4096}, {0, data.length}, {data.length - 3, 3}}) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        try (FileChannel src = FileChannel.open(sealed)) {
          assertEquals(r[1], core.openFileRange(keys, src, r[0], r[1], out, id));
        }
        assertArrayEquals(Arrays.copyOfRange(data, r[0], r[0] + r[1]), out.toByteArray());
      }
      for (int[] r : new int[][] {{data.length, 1}, {5, 0}}) {
        try (FileChannel src = FileChannel.open(sealed)) {
          reason("invalid_input", () -> core.openFileRange(keys, src, r[0], r[1], new ByteArrayOutputStream(), null));
        }
      }
      for (FileVerificationMode mode : FileVerificationMode.values()) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        try (FileChannel src = FileChannel.open(sealed)) {
          assertEquals(data.length, core.openFile(keys, src, out, id, mode));
        }
        assertArrayEquals(data, out.toByteArray());
      }
      // A changed third chunk: WHOLE_FILE writes nothing; PROGRESSIVE has written the first two.
      byte[] obj = Files.readAllBytes(sealed);
      obj[obj.length - 2000] ^= 1;
      Path changed = dir.resolve("changed");
      Files.write(changed, obj);
      for (FileVerificationMode mode : FileVerificationMode.values()) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        try (FileChannel src = FileChannel.open(changed)) {
          assertThrows(PqcaException.class, () -> core.openFile(keys, src, out, null, mode));
        }
        assertEquals(mode == FileVerificationMode.WHOLE_FILE ? 0 : 8192, out.size(), mode.wireName());
      }
      try (FileChannel src = FileChannel.open(sealed)) {
        reason("invalid_request", () -> core.openFile(keys, src, new ByteArrayOutputStream(), null, null));
      }
    }
  }

  @Test
  void filesSealedFromAStreamOpenedFromAFileChangesRefused(@TempDir Path dir) throws IOException {
    try (Core core = new Core(CORE)) {
      String keys = importKeys(core, "docs");
      for (int size : new int[] {0, 15, 4096, 4096 * 3 + 7}) {
        byte[] data = random(size);
        Path sealed = dir.resolve("s" + size);
        try (OutputStream dst = Files.newOutputStream(sealed)) {
          int cut = Math.min(100, size);
          var src = new SequenceInputStream(new ByteArrayInputStream(data, 0, cut),
              new ByteArrayInputStream(data, cut, size - cut));
          Map<String, Object> info = core.sealFile(keys, uuid7(), src, dst, 4096);
          assertEquals(size, Long.parseLong(String.valueOf(info.get("plaintext_length"))));
        }
        ByteArrayOutputStream plain = new ByteArrayOutputStream();
        try (FileChannel src = FileChannel.open(sealed)) {
          assertEquals(size, core.openFile(keys, src, plain));
        }
        assertArrayEquals(data, plain.toByteArray());
      }
      byte[] obj = Files.readAllBytes(dir.resolve("s" + (4096 * 3 + 7)));
      obj[200] ^= 1;
      Path bad = dir.resolve("bad");
      Files.write(bad, obj);
      try (FileChannel src = FileChannel.open(bad)) {
        assertThrows(PqcaException.class, () -> core.openFile(keys, src, new ByteArrayOutputStream()));
      }
    }
  }

  @Test
  void shortAndInconsistentObjectsAreRefusedBeforeAnythingIsWritten(@TempDir Path dir) throws IOException {
    try (Core core = new Core(CORE)) {
      String keys = importKeys(core, "docs");
      ByteArrayOutputStream s = new ByteArrayOutputStream();
      core.sealFile(keys, uuid7(), new ByteArrayInputStream(random(5000)), s, 4096);
      byte[] good = s.toByteArray();
      List<byte[]> cases = new ArrayList<>();
      cases.add(new byte[0]);
      cases.add(Arrays.copyOf(good, 7));
      cases.add(Arrays.copyOf(good, 15));
      for (long flen : new long[] {good.length - 8, good.length, good.length + 100, Long.MAX_VALUE, -1L}) {
        byte[] c = good.clone();
        ByteBuffer.wrap(c, c.length - 8, 8).putLong(flen);
        cases.add(c);
      }
      byte[] half = new byte[(good.length >> 1) + 8];
      System.arraycopy(good, 0, half, 0, good.length >> 1);
      System.arraycopy(good, good.length - 8, half, good.length >> 1, 8);
      cases.add(half);
      int i = 0;
      for (byte[] obj : cases) {
        Path p = dir.resolve("c" + i++);
        Files.write(p, obj);
        ByteArrayOutputStream written = new ByteArrayOutputStream();
        try (FileChannel src = FileChannel.open(p, StandardOpenOption.READ)) {
          PqcaException e = assertThrows(PqcaException.class, () -> core.openFile(keys, src, written));
          assertTrue(List.of("invalid_request", "value_malformed", "size_limit_exceeded").contains(e.reason()),
              e.getMessage());
        }
        assertEquals(0, written.size());
      }
    }
  }
}
