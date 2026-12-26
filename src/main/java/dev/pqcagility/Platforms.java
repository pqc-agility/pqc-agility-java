package dev.pqcagility;

import java.io.File;
import java.util.Locale;
import java.util.Map;

/** The platforms the Rust core is released for, by their release names. */
final class Platforms {
  private Platforms() {}

  /** Release name to library file name. */
  static final Map<String, String> FILES = Map.of(
      "x86_64-linux-gnu", "libpqc_agility.so",
      "x86_64-linux-musl", "libpqc_agility.so",
      "aarch64-linux-gnu", "libpqc_agility.so",
      "aarch64-linux-musl", "libpqc_agility.so",
      "x86_64-macos", "libpqc_agility.dylib",
      "aarch64-macos", "libpqc_agility.dylib",
      "x86_64-windows", "pqc_agility.dll");

  /** Alpine Linux and others with musl instead of glibc. */
  static boolean isMusl() {
    String[] names = new File("/lib").list();
    if (names == null) return false;
    for (String n : names) {
      if (n.startsWith("ld-musl-")) return true;
    }
    return false;
  }

  /** The release name of a platform, such as {@code x86_64-linux-gnu}. */
  static String platform(String osName, String osArch, boolean musl) {
    String os = osName.toLowerCase(Locale.ROOT);
    String arch = switch (osArch.toLowerCase(Locale.ROOT)) {
      case "amd64", "x86_64" -> "x86_64";
      case "aarch64", "arm64" -> "aarch64";
      default -> null;
    };
    String o;
    if (os.startsWith("linux")) o = musl ? "linux-musl" : "linux-gnu";
    else if (os.startsWith("mac") || os.startsWith("darwin")) o = "macos";
    else if (os.startsWith("windows")) o = "windows";
    else o = null;
    String plat = arch != null && o != null ? arch + "-" + o : null;
    if (plat == null || !FILES.containsKey(plat)) {
      throw new PqcaException("unsupported_platform",
          "there is no library for " + osName + " " + osArch + "; build it and set PQCA_LIBRARY");
    }
    return plat;
  }

  /** This machine's release name. */
  static String current() {
    String os = System.getProperty("os.name", "");
    return platform(os, System.getProperty("os.arch", ""), os.toLowerCase(Locale.ROOT).startsWith("linux") && isMusl());
  }
}
