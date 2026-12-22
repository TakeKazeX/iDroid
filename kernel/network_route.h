// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <cstdint>

namespace idroid::trap {
// NetworkLink writes one network-v4 record per IPv4 address. The low bit is
// the original default-route flag. Bits 1..4 and the high 24 bits (ifindex)
// follow tiann/iDroid #1685. Only a matching record can describe this path.
struct NetworkRoute {
  uint32_t addr = 0, mask = 0, gateway = 0;  // network byte order
  uint32_t flags = 0;  // host byte order
  bool published = false;
  bool operator==(const NetworkRoute&) const = default;

  // NECP follows the effective UDP route, not full IPv4 prefix coverage.
  // A working default VPN may deliberately exclude multicast/reserved ranges.
  // Saved metadata alone can never bring the path up.
  bool routed() const { return addr != 0; }
  bool expensive() const { return (flags & 0x60) == 0x60; }  // cost known and metered
  // Keep the Wi-Fi control plane while cellular carries the data path.
  int32_t media(bool wifi_bridge) const {
    return wifi_bridge && functional_type() != 5 ? 0x80 : 0x20;
  }
  uint32_t functional_type() const {  // IFRTYPE_FUNCTIONAL_* in XNU bsd/net/if.h
    if (!(flags & 4)) return 0;
    switch (flags & (2 | 8 | 16)) {
      case 2: return 3;   // Wi-Fi
      case 8: return 5;   // cellular
      case 16: return 2;  // wired
      default: return 0;  // VPN or ambiguous transport
    }
  }
};
NetworkRoute network_route();

// iOS's awdl0, as on a phone: there from boot to shutdown under one index, as services stay
// registered by it, while the host's xos0 behind it comes and goes with an index of its own.
inline constexpr uint32_t kAwdlIndex = 5;
struct AwdlInterface {
  uint32_t index = 0, mtu = 0;  // index: kAwdlIndex, or 0 without AirDrop
  uint8_t mac[6]{};
  uint8_t mac_len = 0;
  uint32_t host = 0;  // xos0's index while it runs, or 0: no link and no address
};
AwdlInterface net_awdl();

// Interface indices between the guest and the host. The guest's en0 is 4 and trades places with
// the host interface behind it (en0). awdl0 is 5, so a host interface that would show as 5 is
// kMovedIndex to the guest: every host index has a guest index of its own and leads back to it.
inline constexpr uint32_t kEthernetIndex = 4, kMovedIndex = 0xffff;
constexpr uint32_t index_to_host(uint32_t index, uint32_t en0, const AwdlInterface& awdl) {
  if (index <= 1) return index;
  if (index == kEthernetIndex) return en0;
  if (awdl.index) {
    if (index == kAwdlIndex) return awdl.host;
    if (index == kMovedIndex) index = kAwdlIndex;
  }
  return en0 > 1 && index == en0 ? kEthernetIndex : index;
}
constexpr uint32_t index_to_guest(uint32_t index, uint32_t en0, const AwdlInterface& awdl) {
  if (index <= 1) return index;
  if (en0 > 1) {
    if (index == en0) return kEthernetIndex;
    if (index == kEthernetIndex) index = en0;
  }
  if (!awdl.index) return index;
  return index == awdl.host ? kAwdlIndex : index == kAwdlIndex ? kMovedIndex : index;
}
}  // namespace idroid::trap
