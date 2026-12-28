// Protect a file: sealed in chunks, each chunk verified before its plaintext is written, and the
// whole file signed (ML-DSA-65). Keys come from the application, so no database is needed.
//
// Run: examples/run.sh files (no database needed).
import dev.pqcagility.Core;
import dev.pqcagility.PqcaException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import java.util.Comparator;
import java.util.Map;
import java.util.UUID;
import java.util.stream.Stream;

public class FilesExample {
  public static void main(String[] args) throws IOException {
    Path dir = Files.createTempDirectory("pqca-files-");
    try (Core core = new Core(Map.of("config_version", 1, "profile", "development", "io", "native"))) {
      // One key version's keys, as the application's secrets store would hold them.
      Map<String, Object> binding = Map.of("org_id", newId(), "key_label", "documents", "key_version", 1);
      Core.KeyPair signingKey = core.generateKey("ML-DSA-65");
      byte[] encryptionKey = new byte[32];
      RANDOM.nextBytes(encryptionKey);
      String keys = core.importFieldKeys(
          Map.of("binding", binding, "status", "active", "cipher", "AES-256-CTR", "mode", "symmetric",
              "key_b64", b64(encryptionKey)),
          Map.of("binding", binding, "status", "active", "algorithm", "ML-DSA-65",
              "public_key_b64", b64(signingKey.publicKey()), "secret_b64", b64(signingKey.privateKey())),
          null);

      // ---- Protect a 3 MB document, streamed from disk.
      byte[] document = new byte[3_000_000];
      for (int i = 0; i < document.length; i++) document[i] = (byte) (i % 251);
      Files.write(dir.resolve("report.pdf"), document);
      Map<String, Object> info;
      try (InputStream src = Files.newInputStream(dir.resolve("report.pdf"));
          OutputStream dst = Files.newOutputStream(dir.resolve("report.pdf.sealed"))) {
        info = core.sealFile(keys, newId(), src, dst);
      }
      System.out.println("protected " + info.get("plaintext_length") + " bytes as " + info.get("chunk_count")
          + " chunks, file " + info.get("file_id"));

      // ---- Open it: every chunk verifies before its plaintext is written.
      try (FileChannel src = FileChannel.open(dir.resolve("report.pdf.sealed"));
          OutputStream dst = Files.newOutputStream(dir.resolve("opened.pdf"))) {
        core.openFile(keys, src, dst);
      }
      System.out.println("opened: same bytes: " + Arrays.equals(Files.readAllBytes(dir.resolve("opened.pdf")), document));

      // ---- Change one byte: the file no longer opens.
      byte[] changed = Files.readAllBytes(dir.resolve("report.pdf.sealed"));
      changed[changed.length >> 1] ^= 1;
      Files.write(dir.resolve("changed.sealed"), changed);
      try (FileChannel src = FileChannel.open(dir.resolve("changed.sealed"))) {
        core.openFile(keys, src, OutputStream.nullOutputStream());
        throw new IllegalStateException("a changed file opened");
      } catch (PqcaException e) {
        System.out.println("one byte changed: refused (" + e.reason() + ")");
      }
    } finally {
      try (Stream<Path> files = Files.walk(dir)) {
        for (Path p : files.sorted(Comparator.reverseOrder()).toList()) Files.delete(p);
      }
    }
  }

  static String b64(byte[] bytes) {
    return Base64.getEncoder().encodeToString(bytes);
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
