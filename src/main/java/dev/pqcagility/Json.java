package dev.pqcagility;

import java.math.BigDecimal;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * A small, strict JSON reader and writer for the requests and answers of the C ABI, so that the
 * package needs no JSON library.
 *
 * <p>Values are {@code null}, {@link Boolean}, {@link Long} (integers that fit), {@link BigInteger}
 * (larger integers), {@link BigDecimal} (numbers with a fraction or exponent), {@link String},
 * {@link List} and {@link Map} (insertion order kept). The reader refuses what the Rust core
 * refuses: duplicate object keys, lone surrogates, control characters in strings, leading zeros,
 * numbers beyond the range of a double, objects and arrays nested more than {@value #MAX_DEPTH}
 * deep, and anything after the value. The writer refuses to write what the core would refuse.
 * A differential test checks both readers against the same texts.
 */
public final class Json {
  /** The most objects and arrays nested in one another, as in the Rust core. */
  public static final int MAX_DEPTH = 127;

  /** The writer's message for nesting past {@value #MAX_DEPTH} levels (interface contracts, Section 4.6). */
  static final String TOO_DEEP = "the request is nested more than 127 levels";

  private Json() {}

  // ---- Writing

  /** The JSON text of a value; {@code byte[]} is written as standard Base64. */
  public static String write(Object value) {
    StringBuilder out = new StringBuilder();
    write(out, value, 0);
    return out.toString();
  }

  /** Numbers the Rust core reads: within the range of a double. */
  private static boolean inRange(Number n) {
    return !Double.isInfinite(n.doubleValue());
  }

  /** {@code depth} counts the objects and arrays around {@code v}. */
  private static void write(StringBuilder out, Object v, int depth) {
    boolean container = v instanceof Map || v instanceof Iterable || v instanceof Object[];
    if (container && depth >= MAX_DEPTH) throw new IllegalArgumentException(TOO_DEEP);
    if (v == null) {
      out.append("null");
    } else if (v instanceof Boolean b) {
      out.append(b ? "true" : "false");
    } else if (v instanceof Long || v instanceof Integer || v instanceof Short || v instanceof Byte
        || v instanceof BigInteger) {
      if (!inRange((Number) v)) throw new IllegalArgumentException("JSON number out of range");
      out.append(v);
    } else if (v instanceof BigDecimal d) {
      if (!inRange(d)) throw new IllegalArgumentException("JSON number out of range");
      out.append(d.toString());
    } else if (v instanceof Double || v instanceof Float) {
      double d = ((Number) v).doubleValue();
      if (Double.isNaN(d) || Double.isInfinite(d)) throw new IllegalArgumentException("a number is NaN or infinite");
      out.append(BigDecimal.valueOf(d).toString());
    } else if (v instanceof CharSequence s) {
      string(out, s.toString());
    } else if (v instanceof byte[] bytes) {
      string(out, java.util.Base64.getEncoder().encodeToString(bytes));
    } else if (v instanceof Actor a) {
      write(out, a.toMap(), depth);
    } else if (v instanceof Map<?, ?> m) {
      out.append('{');
      boolean first = true;
      for (Map.Entry<?, ?> e : m.entrySet()) {
        if (!(e.getKey() instanceof String k)) throw new IllegalArgumentException("JSON object keys must be strings");
        if (!first) out.append(',');
        first = false;
        string(out, k);
        out.append(':');
        write(out, e.getValue(), depth + 1);
      }
      out.append('}');
    } else if (v instanceof Iterable<?> it) {
      out.append('[');
      boolean first = true;
      for (Object o : it) {
        if (!first) out.append(',');
        first = false;
        write(out, o, depth + 1);
      }
      out.append(']');
    } else if (v instanceof Object[] arr) {
      write(out, java.util.Arrays.asList(arr), depth);
    } else {
      throw new IllegalArgumentException("no JSON form for " + v.getClass().getName());
    }
  }

  private static void string(StringBuilder out, String s) {
    out.append('"');
    for (int i = 0; i < s.length(); i++) {
      char c = s.charAt(i);
      if (Character.isHighSurrogate(c)) {
        if (i + 1 < s.length() && Character.isLowSurrogate(s.charAt(i + 1))) {
          out.append(c).append(s.charAt(++i));
          continue;
        }
        throw new IllegalArgumentException("lone surrogate in a string");
      }
      if (Character.isLowSurrogate(c)) throw new IllegalArgumentException("lone surrogate in a string");
      switch (c) {
        case '"' -> out.append("\\\"");
        case '\\' -> out.append("\\\\");
        case '\n' -> out.append("\\n");
        case '\r' -> out.append("\\r");
        case '\t' -> out.append("\\t");
        case '\b' -> out.append("\\b");
        case '\f' -> out.append("\\f");
        default -> {
          if (c < 0x20) out.append(String.format("\\u%04x", (int) c));
          else out.append(c);
        }
      }
    }
    out.append('"');
  }

  // ---- Reading

  /** Reads one JSON value; throws {@link IllegalArgumentException} for anything malformed. */
  public static Object read(String text) {
    Reader r = new Reader(text);
    r.ws();
    Object v = r.value(0);
    r.ws();
    if (r.pos != text.length()) throw r.error("text after the value");
    return v;
  }

  /** Reads a JSON object. */
  @SuppressWarnings("unchecked")
  public static Map<String, Object> readObject(String text) {
    Object v = read(text);
    if (!(v instanceof Map)) throw new IllegalArgumentException("JSON: expected an object");
    return (Map<String, Object>) v;
  }

  private static final class Reader {
    final String s;
    int pos;

    Reader(String s) {
      this.s = s;
    }

    IllegalArgumentException error(String what) {
      return new IllegalArgumentException("JSON: " + what + " at offset " + pos);
    }

    void ws() {
      while (pos < s.length()) {
        char c = s.charAt(pos);
        if (c == ' ' || c == '\t' || c == '\n' || c == '\r') pos++;
        else break;
      }
    }

    /** {@code depth} counts the objects and arrays around the value. */
    Object value(int depth) {
      if (pos >= s.length()) throw error("unexpected end");
      char c = s.charAt(pos);
      if ((c == '{' || c == '[') && depth >= MAX_DEPTH) throw error("nested too deeply");
      return switch (c) {
        case '{' -> object(depth);
        case '[' -> array(depth);
        case '"' -> string();
        case 't' -> literal("true", Boolean.TRUE);
        case 'f' -> literal("false", Boolean.FALSE);
        case 'n' -> literal("null", null);
        default -> {
          if (c == '-' || (c >= '0' && c <= '9')) yield number();
          throw error("unexpected character");
        }
      };
    }

    Object literal(String word, Object v) {
      if (!s.startsWith(word, pos)) throw error("unexpected character");
      pos += word.length();
      return v;
    }

    Map<String, Object> object(int depth) {
      pos++;
      Map<String, Object> m = new LinkedHashMap<>();
      ws();
      if (pos < s.length() && s.charAt(pos) == '}') {
        pos++;
        return m;
      }
      while (true) {
        ws();
        if (pos >= s.length() || s.charAt(pos) != '"') throw error("expected a key");
        String k = string();
        if (m.containsKey(k)) throw error("duplicate key");
        ws();
        expect(':');
        ws();
        m.put(k, value(depth + 1));
        ws();
        if (pos >= s.length()) throw error("unexpected end");
        char c = s.charAt(pos++);
        if (c == '}') return m;
        if (c != ',') throw error("expected , or }");
      }
    }

    List<Object> array(int depth) {
      pos++;
      List<Object> a = new ArrayList<>();
      ws();
      if (pos < s.length() && s.charAt(pos) == ']') {
        pos++;
        return a;
      }
      while (true) {
        ws();
        a.add(value(depth + 1));
        ws();
        if (pos >= s.length()) throw error("unexpected end");
        char c = s.charAt(pos++);
        if (c == ']') return a;
        if (c != ',') throw error("expected , or ]");
      }
    }

    void expect(char c) {
      if (pos >= s.length() || s.charAt(pos) != c) throw error("expected " + c);
      pos++;
    }

    String string() {
      pos++;
      StringBuilder b = new StringBuilder();
      while (true) {
        if (pos >= s.length()) throw error("unterminated string");
        char c = s.charAt(pos++);
        if (c == '"') break;
        if (c < 0x20) throw error("control character in a string");
        if (c == '\\') {
          if (pos >= s.length()) throw error("unterminated string");
          char e = s.charAt(pos++);
          switch (e) {
            case '"' -> b.append('"');
            case '\\' -> b.append('\\');
            case '/' -> b.append('/');
            case 'b' -> b.append('\b');
            case 'f' -> b.append('\f');
            case 'n' -> b.append('\n');
            case 'r' -> b.append('\r');
            case 't' -> b.append('\t');
            case 'u' -> b.append(hex4());
            default -> throw error("bad escape");
          }
        } else {
          b.append(c);
        }
      }
      // Surrogates must pair, whether written raw or escaped.
      for (int i = 0; i < b.length(); i++) {
        char c = b.charAt(i);
        if (Character.isHighSurrogate(c)) {
          if (i + 1 < b.length() && Character.isLowSurrogate(b.charAt(i + 1))) {
            i++;
            continue;
          }
          throw error("lone surrogate");
        }
        if (Character.isLowSurrogate(c)) throw error("lone surrogate");
      }
      return b.toString();
    }

    char hex4() {
      if (pos + 4 > s.length()) throw error("bad \\u escape");
      int v = 0;
      for (int i = 0; i < 4; i++) {
        int d = Character.digit(s.charAt(pos++), 16);
        if (d < 0) throw error("bad \\u escape");
        v = v * 16 + d;
      }
      return (char) v;
    }

    Object number() {
      int start = pos;
      if (s.charAt(pos) == '-') pos++;
      if (pos >= s.length()) throw error("bad number");
      if (s.charAt(pos) == '0') {
        pos++;
        if (pos < s.length() && Character.isDigit(s.charAt(pos))) throw error("leading zero");
      } else if (s.charAt(pos) >= '1' && s.charAt(pos) <= '9') {
        while (pos < s.length() && isDigit(s.charAt(pos))) pos++;
      } else {
        throw error("bad number");
      }
      boolean integral = true;
      if (pos < s.length() && s.charAt(pos) == '.') {
        integral = false;
        pos++;
        int d = pos;
        while (pos < s.length() && isDigit(s.charAt(pos))) pos++;
        if (pos == d) throw error("bad number");
      }
      if (pos < s.length() && (s.charAt(pos) == 'e' || s.charAt(pos) == 'E')) {
        integral = false;
        pos++;
        if (pos < s.length() && (s.charAt(pos) == '+' || s.charAt(pos) == '-')) pos++;
        int d = pos;
        while (pos < s.length() && isDigit(s.charAt(pos))) pos++;
        if (pos == d) throw error("bad number");
      }
      String t = s.substring(start, pos);
      if (!integral) {
        BigDecimal d = new BigDecimal(t);
        if (!inRange(d)) throw error("number out of range");
        return d;
      }
      BigInteger n = new BigInteger(t);
      if (!inRange(n)) throw error("number out of range");
      return n.bitLength() < 64 ? (Object) n.longValue() : n;
    }

    static boolean isDigit(char c) {
      return c >= '0' && c <= '9';
    }
  }

  /** An unmodifiable view, for answers handed to the application. */
  static Map<String, Object> frozen(Map<String, Object> m) {
    return Collections.unmodifiableMap(m);
  }
}
