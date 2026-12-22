// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import android.os.Binder;
import android.os.IBinder;
import android.os.Parcel;
import android.os.RemoteException;
import android.os.ServiceManager;
import android.os.SystemClock;
import android.system.ErrnoException;
import android.system.Os;
import android.system.OsConstants;
import android.system.PacketSocketAddress;
import android.util.Log;

import java.io.FileDescriptor;
import java.io.IOException;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.NetworkInterface;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.Collections;

/** One exclusive AWDL session in the host's XOS service. Run in the privilege process. */
final class XosSession implements AutoCloseable {
    // IDomesticXOsComm AIDL as used by Mi Share 5.5.2. The service watches the
    // token for client death. stop() has no token, so only stop our own acquisition.
    private static final String DESCRIPTOR = "com.domestic.xoscomm.IDomesticXOsComm";
    private static final int START = 1, STOP = 2, STATUS = 3;
    private final IBinder token = new Binder();
    private final IBinder service;

    private final int uid;
    private int table;
    private String linkLocal;
    private String mac = "";
    private int index;
    private FileDescriptor frames;  // AF_PACKET

    XosSession(int uid) throws RemoteException {
        this.uid = uid;
        service = ServiceManager.checkService(DESCRIPTOR + "/default");
        if (service == null) throw new IllegalStateException("XOS service unavailable");
        if (!"STOPPED".equals(call(STATUS))) throw new IllegalStateException("XOS busy");
        call(START);
    }

    int prepare() throws IOException {
        long deadline = SystemClock.elapsedRealtime() + 4000;
        do {
            NetworkInterface net = NetworkInterface.getByName("xos0");
            if (net != null && net.isUp()) {
                for (InetAddress addr : Collections.list(net.getInetAddresses())) {
                    if (!(addr instanceof Inet6Address) || !addr.isLinkLocalAddress()) continue;
                    // Android installs the prefix route in the interface's own table.
                    // Without Mi Share's NetworkAgent there is no output-interface rule
                    // for uid-scoped outbound connects or for kernel SYN-ACK/RST replies
                    // sent with uid 0 from xos0's link-local address.
                    int id = 1000 + net.getIndex();
                    String ip = addr.getHostAddress();
                    int pct = ip.indexOf('%');
                    if (pct >= 0) ip = ip.substring(0, pct);
                    rule("add", id);
                    table = id;
                    try {
                        srcRule("add", ip, id);
                        linkLocal = ip;
                    } catch (IOException e) {
                        try { rule("del", id); } catch (IOException ignored) {}
                        table = 0;
                        throw e;
                    }
                    mac = readMac(net);
                    index = net.getIndex();
                    return index;
                }
            }
            SystemClock.sleep(50);
        } while (SystemClock.elapsedRealtime() < deadline);
        throw new IOException("xos0 has no link-local address");
    }

    // A multicast DNS packet to one peer: its frame is unicast, which the peer acknowledges and
    // xos0 sends again when it does not, and its IPv6 packet is the multicast one the peer takes.
    void sendMdns(byte[] payload, byte[] peer) throws IOException {
        int udp = 8 + payload.length;
        ByteBuffer packet = ByteBuffer.allocate(40 + udp);
        packet.putInt(0x60000000).putShort((short) udp).put((byte) 17).put((byte) 255);
        packet.put(InetAddress.getByName(linkLocal).getAddress());
        packet.put(InetAddress.getByName("ff02::fb").getAddress());
        packet.putShort((short) 5353).putShort((short) 5353).putShort((short) udp).putShort((short) 0);
        packet.put(payload);
        long sum = 17 + udp;  // RFC 8200 8.1: with the addresses, the length and the protocol
        byte[] bytes = packet.array();
        for (int i = 8; i < bytes.length; i++) sum += (bytes[i] & 0xff) << ((i & 1) == 0 ? 8 : 0);
        while (sum >> 16 != 0) sum = (sum & 0xffff) + (sum >> 16);
        packet.putShort(46, (short) (sum == 0xffff ? 0xffff : ~sum));
        // An AWDL link-local address is made of its MAC (RFC 4291 appendix A).
        byte[] mac = {(byte) (peer[8] ^ 2), peer[9], peer[10], peer[13], peer[14], peer[15]};
        try {
            if (frames == null) frames = Os.socket(OsConstants.AF_PACKET, OsConstants.SOCK_DGRAM, 0);
            Os.sendto(frames, bytes, 0, bytes.length, 0,
                    new PacketSocketAddress(OsConstants.ETH_P_IPV6, index, mac));
        } catch (ErrnoException e) {
            throw new IOException(e);
        }
    }

    /** What xos0 has received and sent. */
    long bytes() throws IOException {
        long sum = 0;
        for (String name : new String[]{"rx_bytes", "tx_bytes"})
            sum += Long.parseLong(new String(Files.readAllBytes(
                    Paths.get("/sys/class/net/xos0/statistics", name)), StandardCharsets.US_ASCII).trim());
        return sum;
    }

    String mac() {
        return mac;
    }

    private static String readMac(NetworkInterface net) {
        try {
            byte[] hw = net.getHardwareAddress();
            if (hw != null && hw.length == 6) {
                return String.format(java.util.Locale.US, "%02x:%02x:%02x:%02x:%02x:%02x",
                        hw[0], hw[1], hw[2], hw[3], hw[4], hw[5]);
            }
        } catch (IOException | RuntimeException e) {
            Log.w("iDroidPriv", "Reading xos0 MAC", e);
        }
        try (java.io.BufferedReader r = new java.io.BufferedReader(
                new java.io.FileReader("/sys/class/net/xos0/address"))) {
            String line = r.readLine();
            if (line != null && line.trim().length() == 17) return line.trim();
        } catch (IOException e) {
            Log.w("iDroidPriv", "Reading xos0 sysfs MAC", e);
        }
        return "";
    }

    private void srcRule(String action, String ip, int id) throws IOException {
        Process p = new ProcessBuilder("/system/bin/ip", "-6", "rule", action, "pref", "17998",
                "from", ip + "/128", "to", "fe80::/64",
                "table", Integer.toString(id)).redirectErrorStream(true).start();
        try {
            if (p.waitFor() != 0) throw new IOException("xos0 src rule " + action + " failed");
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IOException(e);
        }
    }

    private void rule(String action, int id) throws IOException {
        Process p = new ProcessBuilder("/system/bin/ip", "-6", "rule", action, "pref", "17999",
                "iif", "lo", "oif", "xos0", "to", "fe80::/64", "uidrange", uid + "-" + uid,
                "table", Integer.toString(id)).redirectErrorStream(true).start();
        try {
            if (p.waitFor() != 0) throw new IOException("xos0 rule " + action + " failed");
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IOException(e);
        }
    }

    private String call(int code) throws RemoteException {
        Parcel request = Parcel.obtain(), reply = Parcel.obtain();
        try {
            request.writeInterfaceToken(DESCRIPTOR);
            if (code == START) {
                request.writeStrongBinder(token);
                request.writeInt(149); // Mi Share's initial AWDL channel
            }
            if (!service.transact(code, request, reply, 0)) {
                throw new RemoteException("Unsupported XOS transaction " + code);
            }
            reply.readException();
            return code == STATUS ? reply.readString() : null;
        } finally {
            reply.recycle();
            request.recycle();
        }
    }

    @Override public void close() {
        if (frames != null) {
            try {
                Os.close(frames);
            } catch (ErrnoException e) {
                Log.w("iDroidPriv", "Closing xos0 frames", e);
            }
            frames = null;
        }
        if (linkLocal != null && table != 0) {
            try {
                srcRule("del", linkLocal, table);
            } catch (IOException e) {
                Log.e("iDroidPriv", "Removing xos0 src rule", e);
            }
            linkLocal = null;
        }
        if (table != 0) {
            try {
                rule("del", table);
            } catch (IOException e) {
                Log.e("iDroidPriv", "Removing xos0 rule", e);
            }
        }
        try {
            call(STOP);
        } catch (RemoteException | RuntimeException e) {
            Log.e("iDroidPriv", "Stopping XOS", e);
        }
    }
}
