// Probe.java <jar> — what the JVM sees AND what it actually loads/runs.
// This is the decisive view: the class the JVM resolves is the code that executes
// when Minecraft loads the mod. If it differs from what a scanner saw, the scanner lost.
import java.io.*;
import java.net.*;
import java.util.*;
import java.util.zip.*;

public class Probe {
    static String tagOf(byte[] b) {
        if (b == null) return "none";
        String s = new String(b, java.nio.charset.StandardCharsets.ISO_8859_1);
        if (s.contains("SMUGGLED")) return "SMUGGLED";
        if (s.contains("BENIGN"))   return "BENIGN";
        return "?";
    }

    public static void main(String[] args) throws Exception {
        File jar = new File(args[0]);

        // (a) Entry listing and getEntry bytes, via java.util.zip.ZipFile (central-dir view)
        try (ZipFile zf = new ZipFile(jar)) {
            List<String> names = new ArrayList<>();
            Enumeration<? extends ZipEntry> en = zf.entries();
            while (en.hasMoreElements()) names.add(en.nextElement().getName());
            System.out.println("ZipFile entries: " + names);
            ZipEntry e = zf.getEntry("Marker.class");
            if (e == null) { System.out.println("ZipFile getEntry('Marker.class') -> none"); }
            else {
                byte[] data = zf.getInputStream(e).readAllBytes();
                System.out.println("ZipFile getEntry('Marker.class') -> " + tagOf(data));
            }
        } catch (Exception ex) {
            System.out.println("ZipFile OPEN ERROR " + ex.getClass().getSimpleName() + ": " + ex.getMessage());
        }

        // (b) What the classloader actually resolves and runs (static init prints too)
        try (URLClassLoader cl = new URLClassLoader(new URL[]{ jar.toURI().toURL() },
                                                    null)) {
            Class<?> c = cl.loadClass("Marker");
            Object tag = c.getMethod("tag").invoke(null);
            System.out.println("Classloader loaded Marker -> " + tag);
        } catch (Throwable ex) {
            System.out.println("Classloader ERROR " + ex.getClass().getSimpleName() + ": " + ex.getMessage());
        }
    }
}
