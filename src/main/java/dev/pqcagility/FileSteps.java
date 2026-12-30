package dev.pqcagility;

import static dev.pqcagility.Pqca.req;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.UncheckedIOException;
import java.nio.ByteBuffer;
import java.nio.channels.SeekableByteChannel;
import java.util.HashMap;
import java.util.Map;

/**
 * The whole-file steps shared by the engine and core handles (Blueprint Section 9.4): constant
 * memory; the application's streams carry the bytes, and the library seals, checks and opens each
 * chunk. The handles differ only in how a file's keys are named: a key label (engine) or an
 * imported key set (core).
 */
final class FileSteps {
  private FileSteps() {}

  /** Seals src to dst; the result has object_length added. Neither stream is closed. */
  static Map<String, Object> seal(Handle h, Map<String, Object> start, InputStream src, OutputStream dst,
      int chunkSize) {
    Map<String, Object> request = new HashMap<>(start);
    request.put("chunk_size", chunkSize);
    Map<String, Object> begin = h.call("seal_file_start", request);
    Object state = begin.get("file_state_id");
    Map<String, Object> r;
    long written = 0;
    try {
      written += put(dst, Handle.unb64(begin.get("prefix_b64")));
      byte[] cur = src.readNBytes(chunkSize);
      while (true) {
        byte[] next = cur.length == chunkSize ? src.readNBytes(chunkSize) : new byte[0];
        boolean last = next.length == 0;
        if (cur.length > 0 || last) {
          Map<String, Object> c = h.call("seal_file_chunk", req("file_state_id", state,
              "plaintext_b64", Handle.b64(cur), "is_final", last));
          written += put(dst, Handle.unb64(c.get("ciphertext_b64")));
        }
        if (last) break;
        cur = next;
      }
      r = h.call("seal_file_finish", req("file_state_id", state));
    } catch (IOException | RuntimeException e) {
      h.call("file_close", req("file_state_id", state));
      if (e instanceof IOException io) throw new UncheckedIOException(io);
      throw (RuntimeException) e;
    }
    try {
      written += put(dst, Handle.unb64(r.remove("suffix_b64")));
    } catch (IOException e) {
      throw new UncheckedIOException(e);
    }
    r.put("object_length", String.valueOf(written));
    return r;
  }

  /** Opens the whole object; returns the plaintext length. */
  static long open(Handle h, Map<String, Object> keys, SeekableByteChannel src, OutputStream dst,
      FileVerificationMode mode, String expectedFileId) {
    if (mode == null) throw new PqcaException("invalid_request", "mode is WHOLE_FILE or PROGRESSIVE");
    try {
      Started s = start(h, keys, src, expectedFileId);
      Object state = s.info.get("file_state_id");
      try {
        long count = Handle.num(s.info.get("chunk_count"));
        if (mode == FileVerificationMode.WHOLE_FILE) {
          Map<String, Object> request = new HashMap<>(keys);
          request.put("prefix_b64", Handle.b64(s.prefix));
          if (expectedFileId != null) request.put("file_id", expectedFileId);
          Object checking = h.call("verify_file_start", request).get("file_state_id");
          try {
            for (long index = 0; index < count; index++) {
              h.call("verify_file_chunk", req("file_state_id", checking,
                  "ciphertext_b64", Handle.b64(chunkAt(h, state, src, s.end, index)), "is_final", index == count - 1));
            }
          } catch (RuntimeException e) {
            h.call("file_close", req("file_state_id", checking));
            throw e;
          }
          h.call("verify_file_finish", req("file_state_id", checking, "footer_b64", Handle.b64(s.footer)));
        }
        for (long index = 0; index < count; index++) {
          Map<String, Object> r = h.call("open_file_chunk", req("file_state_id", state, "index", index,
              "ciphertext_b64", Handle.b64(chunkAt(h, state, src, s.end, index))));
          dst.write(Handle.unb64(r.get("plaintext_b64")));
        }
      } finally {
        h.call("file_close", req("file_state_id", state));
      }
      return Handle.num(s.info.get("plaintext_length"));
    } catch (IOException e) {
      throw new UncheckedIOException(e);
    }
  }

  /** Writes length plaintext bytes from offset, reading only the chunks that hold them. */
  static long range(Handle h, Map<String, Object> keys, SeekableByteChannel src, long offset, long length,
      OutputStream dst, String expectedFileId) {
    try {
      Started s = start(h, keys, src, expectedFileId);
      Object state = s.info.get("file_state_id");
      long written = 0;
      try {
        Map<String, Object> r = h.call("file_chunks_for_range", req("file_state_id", state,
            "offset", offset, "length", length));
        long size = Handle.num(s.info.get("chunk_size"));
        long first = Handle.num(r.get("first"));
        long last = Handle.num(r.get("last"));
        for (long index = first; index <= last; index++) {
          byte[] plain = Handle.unb64(h.call("open_file_chunk", req("file_state_id", state, "index", index,
              "ciphertext_b64", Handle.b64(chunkAt(h, state, src, s.end, index)))).get("plaintext_b64"));
          // The library has checked offset + length against the plaintext length.
          long chunkStart = index * size;
          int begin = (int) Math.max(offset - chunkStart, 0);
          int end = (int) Math.min(offset + length - chunkStart, plain.length);
          dst.write(plain, begin, end - begin);
          written += end - begin;
        }
      } finally {
        h.call("file_close", req("file_state_id", state));
      }
      return written;
    } catch (IOException e) {
      throw new UncheckedIOException(e);
    }
  }

  private record Started(Map<String, Object> info, byte[] prefix, byte[] footer, long end) {}

  /** Reads the prefix and footer, then starts opening (the file signature is verified here). */
  private static Started start(Handle h, Map<String, Object> keys, SeekableByteChannel src, String expectedFileId)
      throws IOException {
    long end = src.size();
    if (end < 16) throw new PqcaException("invalid_request", "the sealed object is too short");
    // Lengths are unsigned 64-bit numbers from the object itself: bounded before any arithmetic.
    long plen = within(h.call("file_prefix_length", req("head_b64", Handle.b64(readAt(src, 0, 8)))).get("length"), end);
    long flen = within(h.call("file_footer_length", req("tail_b64", Handle.b64(readAt(src, end - 8, 8)))).get("length"), end);
    if (plen > end - 8 - flen) throw new PqcaException("invalid_request", "the sealed object is truncated");
    if (plen > Integer.MAX_VALUE || flen > Integer.MAX_VALUE) {
      throw new PqcaException("size_limit_exceeded", "the sealed object's header is too large");
    }
    byte[] prefix = readAt(src, 0, (int) plen);
    byte[] footer = readAt(src, end - 8 - flen, (int) flen);
    Map<String, Object> request = new HashMap<>(keys);
    request.put("prefix_b64", Handle.b64(prefix));
    request.put("footer_b64", Handle.b64(footer));
    if (expectedFileId != null) request.put("file_id", expectedFileId);
    return new Started(h.call("open_file_start", request), prefix, footer, end);
  }

  private static byte[] chunkAt(Handle h, Object state, SeekableByteChannel src, long end, long index)
      throws IOException {
    Map<String, Object> loc = h.call("file_chunk_location", req("file_state_id", state, "index", index));
    long offset = within(loc.get("offset"), end);
    long length = within(loc.get("length"), end - offset);
    if (length > Integer.MAX_VALUE) throw new PqcaException("size_limit_exceeded", "a chunk is too large");
    return readAt(src, offset, (int) length);
  }

  private static long put(OutputStream dst, byte[] bytes) throws IOException {
    dst.write(bytes);
    return bytes.length;
  }

  /** A length the library read from a sealed object, if it is at most max; otherwise invalid_request. */
  private static long within(Object v, long max) {
    java.math.BigInteger n;
    try {
      n = new java.math.BigInteger(String.valueOf(v));
    } catch (NumberFormatException e) {
      throw new PqcaException("internal", "the library answered without the expected number");
    }
    if (n.signum() < 0 || n.compareTo(java.math.BigInteger.valueOf(max)) > 0) {
      throw new PqcaException("invalid_request", "the sealed object is truncated");
    }
    return n.longValueExact();
  }

  /** Exactly length bytes at position, or invalid_request. */
  private static byte[] readAt(SeekableByteChannel ch, long position, int length) throws IOException {
    ByteBuffer buf = ByteBuffer.allocate(length);
    ch.position(position);
    while (buf.hasRemaining()) {
      if (ch.read(buf) <= 0) throw new PqcaException("invalid_request", "the sealed object is truncated");
    }
    return buf.array();
  }
}
