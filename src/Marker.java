// Harmless marker class. Two variants are compiled from this file by build_markers.sh,
// one with TAG=BENIGN and one with TAG=SMUGGLED. Both are the SAME class name (Marker),
// so they can occupy the same JAR entry name — that is the whole point of the demo.
// The class only prints its tag when loaded/run. No payload, no I/O, no network.
public class Marker {
    public static final String TAG = "@@TAG@@";
    static { System.out.println("[Marker static-init] running variant: " + TAG); }
    public static String tag() { return TAG; }
    public static void main(String[] a) { System.out.println("[Marker main] variant: " + TAG); }
}
