// Post-quantum algorithms without a database: ML-DSA-65 signatures and ML-KEM-768 key
// encapsulation, straight from the core.
//
// For applications that keep their own keys, or want one operation without the engine. The
// engine adds what this leaves to you: key versions, policy, the formats that record which
// algorithm protected each value, and rotation.
//
// Run: examples/run.sh core (no database needed).
import static java.nio.charset.StandardCharsets.UTF_8;

import dev.pqcagility.Core;
import java.util.Arrays;
import java.util.Map;

public class CoreExample {
  public static void main(String[] args) {
    try (Core core = new Core(Map.of("config_version", 1, "profile", "development", "io", "native"))) {
      // ---- ML-DSA-65 (FIPS 204): sign and verify
      Core.KeyPair key = core.generateKey("ML-DSA-65");
      byte[] message = "Pay 10.00 EUR to account 12345".getBytes(UTF_8);
      byte[] signature = core.sign("ML-DSA-65", key.privateKey(), message);
      System.out.println("ML-DSA-65: public key " + key.publicKey().length + " bytes, signature " + signature.length + " bytes");
      System.out.println("signature valid: " + core.verify("ML-DSA-65", key.publicKey(), message, signature));
      byte[] changed = "Pay 99.00 EUR to account 12345".getBytes(UTF_8);
      System.out.println("signature valid for a changed message: " + core.verify("ML-DSA-65", key.publicKey(), changed, signature));

      // ---- ML-KEM-768 (FIPS 203): agree on a shared secret
      // The receiver publishes a public key; the sender encapsulates a fresh secret to it.
      Core.KeyPair receiver = core.generateKey("ML-KEM-768");
      Core.Encapsulation sent = core.kemEncapsulate("ML-KEM-768", receiver.publicKey());
      byte[] received = core.kemDecapsulate("ML-KEM-768", receiver.privateKey(), sent.ciphertext());
      System.out.println("ML-KEM-768: public key " + receiver.publicKey().length + " bytes, ciphertext "
          + sent.ciphertext().length + " bytes");
      boolean same = Arrays.equals(sent.sharedSecret(), received);
      System.out.println("both sides hold the same " + received.length + "-byte secret: " + same);
      if (!same) System.exit(1);
    }
  }
}
