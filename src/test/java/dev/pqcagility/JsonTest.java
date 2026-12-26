package dev.pqcagility;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.math.BigDecimal;
import java.math.BigInteger;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

class JsonTest {
  @Test
  void roundTrip() {
    String text = "{\"a\":[1,-2,18446744073709551615,1.5,true,false,null],\"b\":\"x\\\"\\\\\\n\\u0001\\ud83d\\ude00\"}";
    Map<String, Object> m = Json.readObject(text);
    assertEquals(List.of(1L, -2L, new BigInteger("18446744073709551615"), new BigDecimal("1.5"), true, false),
        ((List<?>) m.get("a")).subList(0, 6));
    assertEquals("x\"\\\n\u0001\ud83d\ude00", m.get("b"));
    assertEquals(m, Json.readObject(Json.write(m)));
  }

  @Test
  void bytesAreBase64() {
    assertEquals("\"AQID\"", Json.write(new byte[] {1, 2, 3}));
  }

  @Test
  void strictReading() {
    for (String bad : List.of("", "{", "{\"a\":1,\"a\":2}", "[1,]", "01", "1.", "-", "\"\\ud800\"", "\"\u0001\"",
        "{} x", "nul", "[1 2]", "\"\\x\"", "{\"a\" 1}", "[".repeat(200) + "]".repeat(200))) {
      assertThrows(IllegalArgumentException.class, () -> Json.read(bad), bad);
    }
  }

  @Test
  void loneSurrogatesAreNotWritten() {
    assertThrows(IllegalArgumentException.class, () -> Json.write("\ud800"));
  }
}
