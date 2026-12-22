# SPDX-License-Identifier: GPL-3.0-or-later
"""Replay late Android callbacks and inspect WifiLink's real packets on an in-memory socket."""

from pathlib import Path
import subprocess
import tempfile
import unittest

from test_network_dns import PANEL, STUBS as NETWORK_STUBS


STUBS = dict(NETWORK_STUBS)
del STUBS["dev.idroid.panel.WifiLink"]
STUBS.update({
    "dev.idroid.panel.XosLink": """
        static void start(android.content.Context c) {}
        static void stop() {}
        static int state() { return 0; }
    """,
    "android.content.Context": """
        public static final int RECEIVER_NOT_EXPORTED = 4;
        public final android.net.ConnectivityManager cm = new android.net.ConnectivityManager();
        public final android.net.wifi.WifiManager wm = new android.net.wifi.WifiManager();
        public BroadcastReceiver receiver;
        public Context getApplicationContext() { return this; }
        public <T> T getSystemService(Class<T> type) { return type.cast(type.isInstance(cm) ? cm : wm); }
        public void registerReceiver(BroadcastReceiver r, IntentFilter f, int... flags) { receiver = r; }
        public void unregisterReceiver(BroadcastReceiver r) { if (receiver == r) receiver = null; }
    """,
    "android.content.BroadcastReceiver": "public void onReceive(Context c, Intent i) {}",
    "android.content.Intent": 'public String getAction() { return "scan"; }',
    "android.content.IntentFilter": "public void addAction(String action) {}",
    "android.net.NetworkRequest": """
        public static class Builder {
            public Builder addTransportType(int t) { return this; }
            public Builder addCapability(int c) { return this; }
            public NetworkRequest build() { return new NetworkRequest(); }
        }
    """,
    "android.net.NetworkCapabilities": """
        public static final int TRANSPORT_WIFI=1, NET_CAPABILITY_NOT_VPN=15, NET_CAPABILITY_VALIDATED=16;
        public boolean hasTransport(int t) { return t == TRANSPORT_WIFI; }
        public boolean hasCapability(int c) { return true; }
        public TransportInfo getTransportInfo() { return null; }
    """,
    "android.net.TransportInfo": "",
    "android.net.ConnectivityManager": """
        public Network active;
        public NetworkCallback callback;
        public Runnable duringRegister, duringSeed;
        public final java.util.Set<NetworkCallback> registered =
                java.util.Collections.synchronizedSet(new java.util.HashSet<>());
        public static class NetworkCallback {
            public static final int FLAG_INCLUDE_LOCATION_INFO = 1;
            public NetworkCallback(int... flags) {}
            public void onAvailable(Network n) {}
            public void onCapabilitiesChanged(Network n, NetworkCapabilities c) {}
            public void onLinkPropertiesChanged(Network n, LinkProperties p) {}
            public void onLost(Network n) {}
        }
        public void registerNetworkCallback(NetworkRequest r, NetworkCallback c) {
            registered.add(c);
            callback = c;
            Runnable hook = duringRegister; duringRegister = null;
            if (hook != null) hook.run();
        }
        public void unregisterNetworkCallback(NetworkCallback c) {
            if (!registered.remove(c)) throw new AssertionError("duplicate unregister");
            if (callback == c) callback = null;
        }
        public Network getActiveNetwork() { return active; }
        public NetworkCapabilities getNetworkCapabilities(Network n) { return new NetworkCapabilities(); }
        public LinkProperties getLinkProperties(Network n) {
            Runnable hook = duringSeed; duringSeed = null;
            if (hook != null) hook.run();
            return new LinkProperties();
        }
    """,
    "android.net.wifi.WifiManager": """
        public static final String SCAN_RESULTS_AVAILABLE_ACTION="scan", WIFI_STATE_CHANGED_ACTION="state",
            RSSI_CHANGED_ACTION="signal", NETWORK_STATE_CHANGED_ACTION="network";
        public boolean isWifiEnabled() { return true; }
        public boolean startScan() { return true; }
        public Runnable duringInfo, duringScan;
        public int level;
        public WifiInfo getConnectionInfo() {
            Runnable r = duringInfo; duringInfo = null;
            if (r != null) r.run();
            return null;
        }
        public java.util.List<ScanResult> getScanResults() {
            ScanResult result = new ScanResult(); result.level = level;
            Runnable r = duringScan; duringScan = null;
            if (r != null) r.run();
            return java.util.Collections.singletonList(result);
        }
    """,
    "android.net.wifi.WifiInfo": """
        public static final int SECURITY_TYPE_OPEN=0, SECURITY_TYPE_WEP=1, SECURITY_TYPE_PSK=2,
            SECURITY_TYPE_SAE=3, SECURITY_TYPE_EAP=4, SECURITY_TYPE_OWE=5, SECURITY_TYPE_PASSPOINT_R1_R2=6,
            SECURITY_TYPE_PASSPOINT_R3=7, SECURITY_TYPE_EAP_WPA3_ENTERPRISE=8,
            SECURITY_TYPE_EAP_WPA3_ENTERPRISE_192_BIT=9;
        public int getCurrentSecurityType() { return 0; }
        public int getRssi() { return 0; }
        public int getFrequency() { return 0; }
        public int getTxLinkSpeedMbps() { return 0; }
        public int getLinkSpeed() { return 0; }
        public String getSSID() { return null; }
        public String getBSSID() { return null; }
    """,
    "android.net.wifi.ScanResult": """
        public int frequency = 5180, level;
        public String SSID = "test", BSSID, capabilities;
        public static class InformationElement {
            public int getId() { return 0; }
            public int getIdExt() { return 0; }
            public java.nio.ByteBuffer getBytes() { return null; }
        }
        public java.util.List<InformationElement> getInformationElements() { return null; }
    """,
    "android.net.LocalSocketAddress": """
        public enum Namespace { FILESYSTEM }
        public LocalSocketAddress(String path, Namespace n) {}
    """,
    "android.net.LocalSocket": """
        public static final java.util.concurrent.BlockingQueue<LocalSocket> opened =
                new java.util.concurrent.LinkedBlockingQueue<>();
        public final java.util.concurrent.BlockingQueue<byte[]> packets =
                new java.util.concurrent.LinkedBlockingQueue<>();
        private final java.util.concurrent.CountDownLatch closed = new java.util.concurrent.CountDownLatch(1);
        public void connect(LocalSocketAddress a) throws java.io.IOException { opened.add(this); }
        public LocalSocket getPeerCredentials() { return this; }
        public int getUid() { return 42; }
        public void close() throws java.io.IOException { closed.countDown(); }
        public java.io.InputStream getInputStream() {
            return new java.io.InputStream() {
                public int read() {
                    try { closed.await(); } catch (InterruptedException e) { throw new AssertionError(e); }
                    return -1;
                }
            };
        }
        public java.io.OutputStream getOutputStream() {
            return new java.io.OutputStream() {
                public void write(int b) { throw new AssertionError(); }
                public void write(byte[] packet) { packets.add(packet); }
            };
        }
    """,
    "android.os.Process": "public static int myUid() { return 42; }",
    "dev.idroid.panel.Kernel": """
        static java.io.File home(android.content.Context c) { return new java.io.File("."); }
        static boolean bluetooth() { return false; }
    """,
    "dev.idroid.panel.Device": """
        static Device current(android.content.Context c) { return new Device(); }
        boolean ios() { return false; }
    """,
    "dev.idroid.panel.HostPrivilege": """
        static void onWifiLinkStarted(android.content.Context c) {}
        static void onWifiLinkStopped() {}
        static boolean isAvailable() { return false; }
        static boolean startWifiScan() { throw new AssertionError(); }
        static android.net.wifi.WifiInfo getPrivilegedConnectionInfo() { throw new AssertionError(); }
        static java.util.List<android.net.wifi.ScanResult> getPrivilegedWifiScanResults() { throw new AssertionError(); }
    """,
})

DRIVER = r"""package dev.idroid.panel;
import android.content.*;
import android.net.*;
import java.nio.*;
import java.util.concurrent.*;

public class WifiReplay {
    static Context app = new Context();
    static Network wifi = new Network();

    static <T> T take(BlockingQueue<T> q) throws Exception {
        T next = q.poll(5, TimeUnit.SECONDS);
        if (next == null) throw new AssertionError("missing socket or packet");
        return next;
    }

    static void report(LocalSocket s, boolean associated) throws Exception {
        ByteBuffer b = ByteBuffer.wrap(take(s.packets)).order(ByteOrder.LITTLE_ENDIAN);
        if (b.remaining() != 88 || b.getInt(0) != 0x46574449 || b.getInt(8) != (associated ? 1 : 0))
            throw new AssertionError("wrong Wi-Fi association, expected " + associated);
    }

    static LocalSocket snapshot(boolean associated) throws Exception {
        LocalSocket s = take(LocalSocket.opened);
        report(s, associated);
        ByteBuffer b = ByteBuffer.wrap(take(s.packets)).order(ByteOrder.LITTLE_ENDIAN);
        if (b.getInt(0) != 0x53574449 || b.getInt(8) != 1 || b.getInt(12) != app.wm.level)
            throw new AssertionError("wrong scan table");
        return s;
    }

    static void await(CountDownLatch latch) {
        try {
            if (!latch.await(5, TimeUnit.SECONDS)) throw new AssertionError("blocked lifecycle");
        } catch (InterruptedException e) {
            throw new AssertionError(e);
        }
    }

    // Let stop and a second start complete before the first registration returns.
    static void restartDuringRegistration() throws Exception {
        CountDownLatch entering = new CountDownLatch(1);
        CountDownLatch resume = new CountDownLatch(1);
        app.cm.duringRegister = () -> { entering.countDown(); await(resume); };
        FutureTask<Void> first = new FutureTask<>(() -> { WifiLink.start(app); return null; });
        new Thread(first).start();
        try {
            await(entering);
            WifiLink.stop();
            WifiLink.start(app);
            snapshot(true);
        } finally {
            resume.countDown();
            first.get(5, TimeUnit.SECONDS);
        }
        if (app.cm.registered.size() != 1 || !app.cm.registered.contains(app.cm.callback))
            throw new AssertionError("leaked or removed the wrong callback");
    }

    // The callback has started but has not supplied anything yet. The initial
    // network query should still reach the guest while the callback is blocked.
    static void seedDuringAvailable() throws Exception {
        CountDownLatch querying = new CountDownLatch(1);
        CountDownLatch resume = new CountDownLatch(1);
        FutureTask<Void> callback = new FutureTask<>(() -> {
            app.cm.callback.onAvailable(wifi);
            return null;
        });
        app.cm.duringRegister = () -> {
            app.cm.duringSeed = () -> { querying.countDown(); await(resume); };
            new Thread(callback).start();
            await(querying);
        };
        LocalSocket s;
        try {
            WifiLink.start(app);
            s = snapshot(true);
        } finally {
            resume.countDown();
            callback.get(5, TimeUnit.SECONDS);
        }
        report(s, true);
    }

    public static void main(String[] args) throws Exception {
        app.cm.active = wifi;
        app.wm.level = -60;
        try {
            WifiLink.start(app);
            snapshot(true);
            ConnectivityManager.NetworkCallback old = app.cm.callback;
            WifiLink.stop();
            app.wm.level = -40;
            WifiLink.start(app);
            LocalSocket s = snapshot(true);
            old.onLost(wifi);
            WifiLink.refresh();
            report(s, true);
            app.cm.callback.onLost(wifi);
            report(s, false);
            old.onAvailable(wifi);
            old.onCapabilitiesChanged(wifi, new NetworkCapabilities());
            old.onLinkPropertiesChanged(wifi, new LinkProperties());
            WifiLink.refresh();
            report(s, false);

            // Finish a query after another callback has published a newer snapshot.
            app.cm.callback.onAvailable(wifi);
            report(s, true);
            app.wm.duringInfo = () -> app.cm.callback.onLost(wifi);
            WifiLink.refresh();
            app.wm.duringScan = () -> {
                app.wm.level = -30;
                app.receiver.onReceive(app, new Intent());
            };
            app.receiver.onReceive(app, new Intent());
            s.close(); // the reconnect must replay the latest report and scan table
            snapshot(false);
            WifiLink.stop();
            // A loss during the initial lookup must win over the stale seed.
            app.cm.duringSeed = () -> app.cm.callback.onLost(wifi);
            WifiLink.start(app);
            snapshot(false);
            WifiLink.stop();
            seedDuringAvailable();
            WifiLink.stop();
            restartDuringRegistration();
        } finally {
            WifiLink.stop();
        }
        if (!app.cm.registered.isEmpty() || app.receiver != null) throw new AssertionError("leaked registration");
    }
}
"""


class WifiLinkTest(unittest.TestCase):
    def test_session_callbacks(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            for qualified, body in STUBS.items():
                package, name = qualified.rsplit(".", 1)
                base = " extends android.net.TransportInfo" if name == "WifiInfo" else ""
                (folder / (name + ".java")).write_text(f"package {package}; public class {name}{base} {{{body}}}\n")
            (folder / "WifiReplay.java").write_text(DRIVER)
            sources = [PANEL / name for name in ("WifiLink.java", "LocalSocketInput.java", "BootWait.java")]
            subprocess.run(["javac", "--release", "8", "-Xlint:-options", "-d", tmp,
                            *folder.glob("*.java"), *sources], check=True)
            subprocess.run(["java", "-cp", tmp, "dev.idroid.panel.WifiReplay"], check=True, timeout=20)
