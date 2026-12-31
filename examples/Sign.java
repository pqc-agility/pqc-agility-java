import dev.pqcagility.Core;
import java.nio.charset.StandardCharsets;
import java.util.Map;

public class Sign {
  public static void main(String[] args) {
    try (Core core = new Core(Map.of("config_version", 1, "profile", "development"))) {
      Core.KeyPair key = core.generateKey("ML-DSA-65");
      byte[] hello = "Hello".getBytes(StandardCharsets.UTF_8);
      byte[] signature = core.sign("ML-DSA-65", key.privateKey(), hello);

      System.out.println(core.verify("ML-DSA-65", key.publicKey(), hello, signature)); // true
      System.out.println(core.verify("ML-DSA-65", key.publicKey(),
          "Changed".getBytes(StandardCharsets.UTF_8), signature));                     // false
    }
  }
}
