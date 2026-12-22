// SPDX-License-Identifier: GPL-3.0-or-later

package android.system;

import java.net.SocketAddress;

/** Compile-only: the platform's class is not in the SDK. */
public final class PacketSocketAddress extends SocketAddress {
    public PacketSocketAddress(int protocol, int ifIndex, byte[] hwAddr) {
        throw new UnsupportedOperationException("stub");
    }
}
