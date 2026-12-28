// Messages between two organizations: a bank sends a payment instruction to a partner bank.
//
// The message travels as a WIRE:v1 envelope: the payload is encrypted to the receiver's public
// key (key encapsulation with X25519MLKEM768, a post-quantum hybrid) and signed with the sender's
// ML-DSA-65 key. The receiver checks the signature, the endpoint the message was meant for, and
// that it has not seen the message before (replay protection), then decrypts.
//
// Each organization publishes its public keys and registers the other as a counterparty with a
// channel policy. Both organizations share one database here; in practice each runs its own and
// exchanges public keys out of band.
//
// Run: examples/run.sh messages (see the README).
import static java.nio.charset.StandardCharsets.UTF_8;

import dev.pqcagility.Actor;
import dev.pqcagility.Engine;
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

public class Messages {
  static final String ENDPOINT = "POST /v1/payments";

  public static void main(String[] args) throws IOException {
    Map<String, Object> config = config();
    String sender = newId();
    String receiver = newId();
    Actor actor = new Actor(newId(), newId(), "CHG-1005");

    // ---- Setup (once): each organization's own keys
    try (Provisioning admin = new Provisioning(withDatabase(config, "PQCA_POL"))) {
      for (String org : List.of(sender, receiver)) admin.assignProfile("NIST_FIPS", "2026-01-01", actor, org);
    }
    long signing;
    long receiving;
    try (Provisioning provisioning = new Provisioning(withDatabase(config, "PQCA_PROV"))) {
      // The sender signs with "payments-out"; the receiver decrypts with "payments-in".
      signing = version(provisioning.addKeyVersion("payments-out", actor,
          new Provisioning.KeyOptions(sender, null, null, "ML-DSA-65", null, false)));
      receiving = version(provisioning.addKeyVersion("payments-in", actor,
          new Provisioning.KeyOptions(receiver, null, "X25519MLKEM768", "ML-DSA-65", null, false)));
    }

    // ---- Each organization publishes its public keys (sent to the other out of band).
    Map<String, Object> senderKeys;
    Map<String, Object> receiverKeys;
    try (Engine engine = new Engine(config)) {
      senderKeys = engine.publicKeys("payments-out", signing, sender);
      receiverKeys = engine.publicKeys("payments-in", receiving, receiver);
    }

    // ---- Each registers the other, imports its public keys, and sets the channel policy.
    String toReceiver;
    try (Provisioning provisioning = new Provisioning(withDatabase(config, "PQCA_PROV"))) {
      toReceiver = provisioning.registerCounterparty(receiver, "Receiver Bank", actor, sender);
      provisioning.importCounterpartyKeys(toReceiver, "payments-in", receiving, actor, receiverKeys.get("encryption"), null);
      String fromSender = provisioning.registerCounterparty(sender, "Sender Bank", actor, receiver);
      provisioning.importCounterpartyKeys(fromSender, "payments-out", signing, actor, null, senderKeys.get("signature"));
      for (String[] side : new String[][] {{sender, toReceiver, "outbound"}, {receiver, fromSender, "inbound"}}) {
        provisioning.upsertWireChannelPolicy(actor, Map.of(
            "org_id", side[0], "counterparty_id", side[1], "channel", "b2b", "direction", side[2],
            "signer_key_label", "payments-out", "recipient_key_label", "payments-in", "replay_window_seconds", 300));
      }
    }

    try (Engine engine = new Engine(config)) {
      // ---- The sender seals a message for the receiver.
      String envelope = engine.sealWire("b2b", sender, "{\"amount\":\"10.00\",\"currency\":\"EUR\"}".getBytes(UTF_8),
          new Engine.WireOptions(toReceiver, null, newId(), ENDPOINT, null, null, null));
      System.out.println("envelope: " + envelope.length() + " bytes of JSON");

      // ---- The receiver opens it at the endpoint it was meant for.
      Engine.OpenedWire opened = engine.openWire(envelope, "b2b", receiver, ENDPOINT);
      String who = sender.equals(opened.senderOrgId()) ? "the sender bank" : "someone else";
      System.out.println("from " + who + ": " + new String(opened.payload(), UTF_8));

      // The same message again is a replay; at another endpoint it is out of context.
      for (String[] attempt : new String[][] {{"sent again", ENDPOINT}, {"at another endpoint", "POST /v1/refunds"}}) {
        try {
          engine.openWire(envelope, "b2b", receiver, attempt[1]);
          throw new IllegalStateException("a message opened " + attempt[0]);
        } catch (PqcaException e) {
          System.out.println(attempt[0] + ": refused (" + e.reason() + ")");
        }
      }
    }
  }

  static long version(Map<String, Object> binding) {
    return ((Number) binding.get("key_version")).longValue();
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
