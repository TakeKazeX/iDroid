// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import android.os.IBinder;
import android.os.Parcel;
import android.os.RemoteException;
import android.os.SystemClock;
import android.util.Log;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.NetworkInterface;
import java.net.StandardProtocolFamily;
import java.net.StandardSocketOptions;
import java.nio.ByteBuffer;
import java.nio.channels.DatagramChannel;
import java.nio.channels.SelectionKey;
import java.nio.channels.Selector;
import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;

/**
 * Carries multicast DNS between the guest and AirDrop peers by unicast.
 *
 * Multicast is often lost on xos0, both ways, while unicast arrives. The host's AWDL service
 * repeats each peer's _airdrop records from the peer's own address, so that is where the peers
 * are found.
 *
 * The guest's queries go to each peer's port, which answers them there. Its answers and
 * announcements go in the peer's own frames (XosSession.sendMdns), as a peer takes no answer by
 * unicast. What comes back is handed to the guest as multicast, with no hops, so it stays on this
 * device.
 *
 * A Mac busy on Wi-Fi hardly listens to AWDL until it has sent something to a peer, and the
 * guest's own queries back off to minutes apart. While the guest looks for peers, each is also
 * asked for Rapport's services: often until its first answer, then to keep it listening. The rest
 * of the time the guest is asked for them, as the queries of a peer that looks may not arrive.
 */
final class XosPeers extends Thread {
    private static final int PORT = 5353, SEARCH_MS = 30000, QUERY_MS = 2000, FIRST_MS = 200,
            PEER_MS = 30000;
    private static final ByteBuffer QUERY = query("_appSvcPrePair", "_applicationServicePairing");
    private final NetworkInterface link;
    private final IBinder server;
    private final Selector selector;
    // What was handed to the guest and is yet to come round to the group's socket.
    private final Set<ByteBuffer> handed = new HashSet<>();
    private volatile boolean stopped;
    private volatile long searchEnd;

    XosPeers(NetworkInterface link, IBinder server) throws IOException {
        super("xos-peers");
        this.link = link;
        this.server = server;
        selector = Selector.open();
    }

    void search() {
        searchEnd = SystemClock.elapsedRealtime() + SEARCH_MS;
        selector.wakeup();
    }

    void finish() {
        stopped = true;
        selector.wakeup();
    }

    @Override public void run() {
        try (Selector s = selector; DatagramChannel group = open(); DatagramChannel own = open()) {
            InetAddress mdns = Inet6Address.getByAddress(null,
                    InetAddress.getByName("ff02::fb").getAddress(), link.getIndex());
            InetAddress self = linkLocal();
            // Bound to their addresses, neither takes the unicast of other interfaces from
            // the guest's own socket on this port.
            group.bind(new InetSocketAddress(mdns, PORT));
            group.join(mdns, link);
            own.bind(new InetSocketAddress(self, PORT));
            own.setOption(StandardSocketOptions.IP_MULTICAST_IF, link);
            own.setOption(StandardSocketOptions.IP_MULTICAST_TTL, 0);
            own.setOption(StandardSocketOptions.IP_MULTICAST_LOOP, true);
            group.register(s, SelectionKey.OP_READ);
            own.register(s, SelectionKey.OP_READ);
            poll(s, group, own, self, new InetSocketAddress(mdns, PORT));
        } catch (IOException e) {
            Log.w("iDroid", "Querying AirDrop peers", e);
        }
    }

    private void poll(Selector s, DatagramChannel group, DatagramChannel own, InetAddress self,
            InetSocketAddress guest) throws IOException {
        Map<InetSocketAddress, Long> peers = new HashMap<>();  // when last heard
        Set<InetSocketAddress> answered = new HashSet<>();
        ByteBuffer packet = ByteBuffer.allocate(9000);
        long next = 0, search = 0;
        while (!stopped) {
            long now = SystemClock.elapsedRealtime(), end = searchEnd;
            if (search != end) {  // a new search
                search = end;
                answered.clear();
                next = 0;
            }
            peers.values().removeIf(heard -> now - heard > PEER_MS);
            if (!peers.isEmpty() && now >= next) {
                if (now < end) {
                    for (InetSocketAddress peer : peers.keySet()) ask(own, QUERY, peer);
                } else {
                    hand(own, QUERY, guest);
                }
                next = now + (now >= end || answered.containsAll(peers.keySet()) ? QUERY_MS : FIRST_MS);
            }
            s.select(peers.isEmpty() ? 0 : Math.max(1, next - now));
            s.selectedKeys().clear();
            InetSocketAddress from;
            while ((from = receive(group, packet)) != null) {
                if (from.getPort() != PORT) continue;
                if (!from.getAddress().equals(self)) {
                    if (peers.put(from, SystemClock.elapsedRealtime()) == null) next = 0;
                } else if (handed.remove(packet)) {
                    continue;
                } else if (isAnswer(packet)) {
                    for (InetSocketAddress peer : peers.keySet()) announce(packet, peer);
                } else {
                    for (InetSocketAddress peer : peers.keySet()) ask(own, packet, peer);
                }
            }
            while ((from = receive(own, packet)) != null) {
                if (from.getPort() != PORT) continue;
                if (from.getAddress().equals(self)) {
                    // The guest's answer to a query handed to it that wanted unicast.
                    for (InetSocketAddress peer : peers.keySet()) announce(packet, peer);
                    continue;
                }
                if (isAnswer(packet)) answered.add(from);
                hand(own, packet, guest);
            }
        }
    }

    private void hand(DatagramChannel own, ByteBuffer packet, InetSocketAddress guest)
            throws IOException {
        if (handed.size() >= 64) handed.clear();  // some were lost on the way round
        ByteBuffer copy = ByteBuffer.allocate(packet.remaining());
        copy.put(packet.duplicate()).flip();
        handed.add(copy);
        own.send(packet.duplicate(), guest);
    }

    private void announce(ByteBuffer packet, InetSocketAddress peer) throws IOException {
        if (packet.remaining() > link.getMTU() - 48) return;  // the IPv6 and UDP headers
        byte[] payload = new byte[packet.remaining()];
        packet.duplicate().get(payload);
        Parcel data = Parcel.obtain();
        try {
            data.writeInterfaceToken(PrivilegeRootServer.DESCRIPTOR);
            data.writeByteArray(payload);
            data.writeByteArray(peer.getAddress().getAddress());
            server.transact(PrivilegeRootServer.CODE_XOS_MDNS, data, null, IBinder.FLAG_ONEWAY);
        } catch (RemoteException e) {
            throw new IOException(e);  // the session went with its process
        } finally {
            data.recycle();
        }
    }

    private static boolean isAnswer(ByteBuffer packet) {
        return packet.limit() > 2 && packet.get(2) < 0;  // the QR bit
    }

    // A peer that has gone is no reason to stop asking the others.
    private static void ask(DatagramChannel own, ByteBuffer query, InetSocketAddress peer) {
        try {
            own.send(query.duplicate(), peer);
        } catch (IOException e) {
            Log.w("iDroid", "Querying AirDrop peer", e);
        }
    }

    private static InetSocketAddress receive(DatagramChannel channel, ByteBuffer packet)
            throws IOException {
        packet.clear();
        InetSocketAddress from = (InetSocketAddress) channel.receive(packet);
        packet.flip();
        return from;
    }

    private static DatagramChannel open() throws IOException {
        DatagramChannel channel = DatagramChannel.open(StandardProtocolFamily.INET6);
        channel.setOption(StandardSocketOptions.SO_REUSEADDR, true);
        channel.configureBlocking(false);
        return channel;
    }

    private InetAddress linkLocal() throws IOException {
        for (InetAddress address : Collections.list(link.getInetAddresses())) {
            if (address instanceof Inet6Address && address.isLinkLocalAddress()) return address;
        }
        throw new IOException("xos0 has no link-local address");
    }

    // RFC 1035: a header with the count of questions, then each name in labels, PTR, IN.
    private static ByteBuffer query(String... services) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] header = new byte[12];
        header[5] = (byte) services.length;
        out.write(header, 0, header.length);
        for (String service : services) {
            for (String label : new String[]{service, "_tcp", "local"}) {
                byte[] bytes = label.getBytes(StandardCharsets.US_ASCII);
                out.write(bytes.length);
                out.write(bytes, 0, bytes.length);
            }
            out.write(new byte[]{0, 0, 12, 0, 1}, 0, 5);
        }
        return ByteBuffer.wrap(out.toByteArray());
    }
}
