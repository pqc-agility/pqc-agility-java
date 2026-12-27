package dev.pqcagility;

import static dev.pqcagility.TestSupport.random;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.MessageDigest;
import java.util.HexFormat;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** Finding and extracting the native library. */
class LoaderTest {
  static String sha256(byte[] b) throws Exception {
    return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(b));
  }

  static long entries(Path dir) throws IOException {
    try (Stream<Path> s = Files.list(dir)) {
      return s.count();
    }
  }

  @Test
  void aMatchingLibraryIsExtractedIntoAFolderOnlyTheUserCanOpen(@TempDir Path tmp) throws Exception {
    byte[] lib = random(4096);
    Path p = NativeLib.extract(new ByteArrayInputStream(lib), sha256(lib), "libpqc_agility.so", tmp);
    assertEquals(sha256(lib), NativeLib.sha256(p));
    if (FileSystems.getDefault().supportedFileAttributeViews().contains("posix")) {
      assertEquals("rwx------", PosixFilePermissions.toString(Files.getPosixFilePermissions(p.getParent())));
    }
    NativeLib.removeQuietly(p);
    assertEquals(0, entries(tmp), "nothing is left after the library is loaded");
  }

  @Test
  void aLibraryWithAnotherHashIsRefusedAndRemoved(@TempDir Path tmp) throws Exception {
    byte[] lib = random(4096);
    PqcaException e = assertThrows(PqcaException.class,
        () -> NativeLib.extract(new ByteArrayInputStream(lib), sha256(random(8)), "libpqc_agility.so", tmp));
    assertEquals("library_hash_mismatch", e.reason());
    assertEquals(0, entries(tmp));
  }

  @Test
  void onWindowsTheLibraryIsKeptOncePerVersionAndCheckedAgain(@TempDir Path tmp) throws Exception {
    byte[] lib = random(4096);
    String h = sha256(lib);
    Path first = NativeLib.extractKept(new ByteArrayInputStream(lib), h, "pqc_agility.dll", tmp);
    assertEquals(tmp.resolve("pqc-agility-" + h.substring(0, 16)).resolve("pqc_agility.dll"), first);
    assertEquals(1, entries(tmp), "the temporary extraction folder is removed");
    // Reused without reading the packaged copy again.
    assertEquals(first, NativeLib.extractKept(new ByteArrayInputStream(new byte[0]), h, "pqc_agility.dll", tmp));
    // A changed copy is never used: a fresh one replaces it.
    Files.write(first, random(4096));
    assertEquals(first, NativeLib.extractKept(new ByteArrayInputStream(lib), h, "pqc_agility.dll", tmp));
    assertEquals(h, NativeLib.sha256(first));
    assertEquals(1, entries(tmp));
  }

  @Test
  void platformNames() {
    assertEquals("x86_64-linux-gnu", Platforms.platform("Linux", "amd64", false));
    assertEquals("x86_64-linux-musl", Platforms.platform("Linux", "amd64", true));
    assertEquals("aarch64-linux-gnu", Platforms.platform("Linux", "aarch64", false));
    assertEquals("aarch64-linux-musl", Platforms.platform("Linux", "aarch64", true));
    assertEquals("aarch64-macos", Platforms.platform("Mac OS X", "aarch64", false));
    assertEquals("x86_64-macos", Platforms.platform("Mac OS X", "x86_64", false));
    assertEquals("x86_64-windows", Platforms.platform("Windows 11", "amd64", false));
    for (String[] bad : new String[][] {{"Windows 11", "aarch64"}, {"FreeBSD", "amd64"}, {"Linux", "riscv64"}}) {
      assertEquals("unsupported_platform",
          assertThrows(PqcaException.class, () -> Platforms.platform(bad[0], bad[1], false)).reason());
    }
    assertFalse(Platforms.FILES.isEmpty());
    for (String plat : Platforms.FILES.keySet()) assertTrue(NativeLib.artifactSuffix(plat).contains("-"), plat);
  }
}
