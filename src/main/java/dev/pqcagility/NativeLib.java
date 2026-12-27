package dev.pqcagility;

import com.sun.jna.Library;
import com.sun.jna.Memory;
import com.sun.jna.Native;
import com.sun.jna.Pointer;
import com.sun.jna.ptr.LongByReference;
import com.sun.jna.ptr.PointerByReference;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.Map;

/**
 * The Rust core's C library, loaded through JNA.
 *
 * <p>The declarations mirror {@code crates/pqc-agility-ffi/include/pqc_agility.h}; a test checks
 * that they declare the same functions. Strings the library returns are read, then released with
 * {@code pqca_string_free}, which wipes them (answers may hold plaintext).
 *
 * <p>Where the library comes from, in this order: the {@code PQCA_LIBRARY} environment variable
 * (or the {@code pqca.library} system property), a path the application chooses; otherwise the
 * library in this platform's native artifact on the class path, extracted to a new private
 * temporary folder and loaded only if its SHA-256 matches the list in this package.
 */
final class NativeLib {
  /** The C ABI major version this package is written for (PQCA_ABI_MAJOR in the header). */
  static final int ABI_MAJOR = 2;

  /** The C declarations. uint64_t handles are Java longs. */
  interface Api extends Library {
    String pqca_version();

    int pqca_abi_major();

    void pqca_string_free(Pointer s);

    int pqca_engine_open(Pointer configJson, LongByReference out, PointerByReference errorJson);

    void pqca_engine_close(long handle);

    int pqca_engine_call(long handle, Pointer operation, Pointer requestJson,
        PointerByReference responseJson, PointerByReference errorJson);

    int pqca_provisioning_open(Pointer configJson, LongByReference out, PointerByReference errorJson);

    void pqca_provisioning_close(long handle);

    int pqca_provisioning_call(long handle, Pointer operation, Pointer requestJson,
        PointerByReference responseJson, PointerByReference errorJson);

    int pqca_erasure_open(Pointer configJson, LongByReference out, PointerByReference errorJson);

    void pqca_erasure_close(long handle);

    int pqca_erasure_call(long handle, Pointer operation, Pointer requestJson,
        PointerByReference responseJson, PointerByReference errorJson);

    int pqca_core_open(Pointer configJson, LongByReference out, PointerByReference errorJson);

    void pqca_core_close(long handle);

    int pqca_core_call(long handle, Pointer operation, Pointer requestJson,
        PointerByReference responseJson, PointerByReference errorJson);
  }

  /** The SHA-256 of each platform's library, written into this package when it is released. */
  static final String HASHES_RESOURCE = "/dev/pqcagility/native-libraries.properties";

  private static volatile Api api;

  private NativeLib() {}

  /** The loaded library (loaded once, on first use). */
  static Api api() {
    Api a = api;
    if (a == null) {
      synchronized (NativeLib.class) {
        a = api;
        if (a == null) {
          a = load();
          api = a;
        }
      }
    }
    return a;
  }

  @SuppressWarnings("removal") // AccessController: still needed before Java 24, harmless after
  private static Api loadWithOwnContext(String path) {
    return java.security.AccessController.doPrivileged(
        (java.security.PrivilegedAction<Api>) () -> Native.load(path, Api.class));
  }

  private static Api load() {
    Located found = locate();
    Api a;
    // JNA starts its cleaner thread here (the loaded library stays registered with it), and a new
    // thread keeps the context class loader of the thread that starts it and, before Java 24, the
    // protection domains of the code on its stack. In a servlet container that is the web
    // application calling first, which would stay in memory after its undeploy when this package
    // is shared (in Tomcat's lib folder). So the load runs with this package's own loader and
    // protection domain only.
    Thread current = Thread.currentThread();
    ClassLoader context = current.getContextClassLoader();
    current.setContextClassLoader(NativeLib.class.getClassLoader());
    try {
      a = loadWithOwnContext(found.path().toString());
    } finally {
      current.setContextClassLoader(context);
      // A loaded library stays mapped after its file is removed (Linux, macOS), so nothing is
      // left in the temporary folder, even if the JVM is killed later.
      if (found.removeAfterLoad()) removeQuietly(found.path());
    }
    int major;
    try {
      major = a.pqca_abi_major();
    } catch (UnsatisfiedLinkError e) {
      major = 1; // 0.1.0-beta.4 and older report no ABI version
    }
    if (major != ABI_MAJOR) {
      throw new PqcaException("unsupported", "the PQC Agility library at " + found.path() + " has C ABI " + major
          + "; this package needs C ABI " + ABI_MAJOR + ": use the library released with this package");
    }
    return a;
  }

  /** A library to load, and whether its file (and folder) is removed once it is loaded. */
  record Located(Path path, boolean removeAfterLoad) {}

  /** The library's path, extracting the packaged one when needed. */
  static Located locate() {
    String explicit = System.getProperty("pqca.library");
    if (explicit == null || explicit.isEmpty()) explicit = System.getenv("PQCA_LIBRARY");
    if (explicit != null && !explicit.isEmpty()) return new Located(Path.of(explicit).toAbsolutePath(), false);
    String plat = Platforms.current();
    String file = Platforms.FILES.get(plat);
    String resource = "/dev/pqcagility/native/" + plat + "/" + file;
    String expected = expectedHash(plat);
    try (InputStream in = NativeLib.class.getResourceAsStream(resource)) {
      if (in == null) {
        throw new PqcaException("library_not_found", "PQC Agility library not found: add the artifact "
            + "dev.pqcagility:pqc-agility-native-" + artifactSuffix(plat) + " (or pqc-agility-native-all), "
            + "or set PQCA_LIBRARY to " + file);
      }
      if (expected == null) {
        throw new PqcaException("library_not_found", "this build of the package lists no SHA-256 for " + plat
            + ": set PQCA_LIBRARY to " + file);
      }
      Path tmp = Path.of(System.getProperty("java.io.tmpdir"));
      return plat.endsWith("windows") ? new Located(extractKept(in, expected, file, tmp), false)
          : new Located(extract(in, expected, file, tmp), true);
    } catch (IOException e) {
      throw new PqcaException("library_not_found", "could not extract the PQC Agility library: " + e.getMessage());
    }
  }

  /**
   * Copies the library into a new folder under tmp that only this user can open (POSIX: rwx------)
   * and returns its path if its SHA-256 is the expected one; otherwise removes it and refuses.
   */
  static Path extract(InputStream in, String expected, String file, Path tmp) throws IOException {
    Path dir = Files.createTempDirectory(tmp, "pqc-agility-");
    Path target = dir.resolve(file);
    try {
      Files.copy(in, target);
      if (!sha256(target).equals(expected)) {
        throw new PqcaException("library_hash_mismatch",
            "the packaged library does not have the SHA-256 this package lists: not loaded");
      }
      return target;
    } catch (IOException | RuntimeException e) {
      removeQuietly(target);
      throw e;
    }
  }

  /**
   * Windows: a loaded DLL cannot be deleted, so the library is kept once per version, in
   * {@code pqc-agility-<first 16 hex digits of its SHA-256>} under the user's own temporary folder,
   * and reused when its SHA-256 still matches (it is checked on every load).
   */
  static Path extractKept(InputStream in, String expected, String file, Path tmp) throws IOException {
    Path dir = tmp.resolve("pqc-agility-" + expected.substring(0, 16));
    Path kept = dir.resolve(file);
    if (Files.isRegularFile(kept, java.nio.file.LinkOption.NOFOLLOW_LINKS) && sha256(kept).equals(expected)) {
      return kept;
    }
    Path fresh = extract(in, expected, file, tmp);
    try {
      Files.createDirectories(dir);
      Files.move(fresh, kept, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
    } catch (IOException e) {
      // Another process put it there first (or the file is in use): use whichever matches.
      if (Files.isRegularFile(kept, java.nio.file.LinkOption.NOFOLLOW_LINKS) && sha256(kept).equals(expected)) {
        removeQuietly(fresh);
        return kept;
      }
      return fresh;
    }
    removeQuietly(fresh); // the moved file is gone: this removes its empty folder
    return kept;
  }

  /** Removes a file and its folder, if they can be removed. */
  static void removeQuietly(Path file) {
    try {
      Files.deleteIfExists(file);
      Path dir = file.getParent();
      if (dir != null && dir.getFileName().toString().startsWith("pqc-agility-")) Files.deleteIfExists(dir);
    } catch (IOException ignored) {
      // a loaded DLL on Windows, or a folder that is not empty: left as it is
    }
  }

  /** The artifact name suffix of a platform, as in the npm packages: linux-x64-gnu, win32-x64, ... */
  static String artifactSuffix(String plat) {
    return switch (plat) {
      case "x86_64-linux-gnu" -> "linux-x64-gnu";
      case "x86_64-linux-musl" -> "linux-x64-musl";
      case "aarch64-linux-gnu" -> "linux-arm64-gnu";
      case "aarch64-linux-musl" -> "linux-arm64-musl";
      case "x86_64-macos" -> "darwin-x64";
      case "aarch64-macos" -> "darwin-arm64";
      case "x86_64-windows" -> "win32-x64";
      default -> throw new IllegalArgumentException(plat);
    };
  }

  private static String expectedHash(String plat) {
    try (InputStream in = NativeLib.class.getResourceAsStream(HASHES_RESOURCE)) {
      if (in == null) return null;
      java.util.Properties p = new java.util.Properties();
      p.load(in);
      String h = p.getProperty(plat);
      return h == null ? null : h.trim().toLowerCase(java.util.Locale.ROOT);
    } catch (IOException e) {
      return null;
    }
  }

  static String sha256(Path p) throws IOException {
    try {
      MessageDigest md = MessageDigest.getInstance("SHA-256");
      try (InputStream in = Files.newInputStream(p)) {
        byte[] buf = new byte[1 << 16];
        int n;
        while ((n = in.read(buf)) > 0) md.update(buf, 0, n);
      }
      return HexFormat.of().formatHex(md.digest());
    } catch (NoSuchAlgorithmException e) {
      throw new IllegalStateException(e);
    }
  }

  // ---- Strings across the boundary

  /**
   * A NUL-terminated UTF-8 copy of text in native memory; clear it after the call. Text with a NUL
   * character is refused: the library would read only the part before it.
   */
  static Memory cstr(String text) {
    if (text.indexOf('\0') >= 0) throw new PqcaException("invalid_request", "text contains a NUL character");
    byte[] b = text.getBytes(StandardCharsets.UTF_8);
    Memory m = new Memory(b.length + 1L);
    m.write(0, b, 0, b.length);
    m.setByte(b.length, (byte) 0);
    java.util.Arrays.fill(b, (byte) 0);
    return m;
  }

  /** Reads and frees (wipes) a string the library returned; null for a null pointer. */
  static String take(Pointer p) {
    if (p == null) return null;
    try {
      return p.getString(0, StandardCharsets.UTF_8.name());
    } finally {
      api().pqca_string_free(p);
    }
  }

  /** The failure the library reported, as an exception. */
  static PqcaException fail(int code, Pointer errorJson) {
    String text = take(errorJson);
    if (text == null) return new PqcaException("internal", "call failed with status " + code);
    try {
      Map<String, Object> e = Json.readObject(text);
      Object reason = e.get("reason");
      Object message = e.get("message");
      Object corr = e.get("correlation_id");
      return new PqcaException(reason instanceof String r ? r : "internal",
          message instanceof String m ? m : "", corr instanceof String c ? c : null);
    } catch (IllegalArgumentException ex) {
      return new PqcaException("internal", "call failed with status " + code);
    }
  }
}
