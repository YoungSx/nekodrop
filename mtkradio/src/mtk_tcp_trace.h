// SPDX-License-Identifier: GPL-2.0-only
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <optional>
#include <string>

namespace mtk::tcp_trace {

struct Syn {
  std::array<uint8_t, 6> peer{};
  std::array<uint8_t, 16> source{}, destination{};
  uint16_t source_port = 0, destination_port = 0, qos_sequence = 0;
  uint32_t sequence = 0;
  uint8_t flags = 0;
};

// Only ordinary AWDL IPv6 TCP handshakes. Never scan arbitrary payload bytes,
// parse an A-MSDU as a single frame, or retain TLS/file contents.
inline std::optional<Syn> parse(const uint8_t *f, size_t len) {
  if (!f || len < 24 || ((f[0] & 0xfcu) != 8u && (f[0] & 0xfcu) != 0x88u) ||
      (f[1] & 0x47u) != 0 || (f[22] & 0x0fu) != 0) return {};
  static constexpr uint8_t bssid[] = {0, 0x25, 0, 0xff, 0x94, 0x73};
  if (std::memcmp(f + 16, bssid, sizeof(bssid))) return {};
  const bool qos = (f[0] & 0x80u) != 0;
  size_t header = qos ? 26u : 24u;
  if (len < header || (qos && (f[24] & 0x80u))) return {};
  if (qos && (f[1] & 0x80u)) header += 4; // HT Control.
  static constexpr uint8_t llc[] = {0xaa, 0xaa, 3, 0, 0x17, 0xf2, 8, 0};
  if (len < header + 16 + 40 + 20 || std::memcmp(f + header, llc, sizeof(llc))) return {};
  const uint8_t *awdl = f + header + 8;
  if (awdl[0] != 3 || awdl[1] != 4 || awdl[6] != 0x86 || awdl[7] != 0xdd) return {};
  const uint8_t *ip = awdl + 8;
  if ((ip[0] >> 4) != 6 || ip[6] != 6) return {}; // No extension headers.
  const size_t payload = (size_t(ip[4]) << 8) | ip[5];
  if (payload < 20 || payload > len - header - 16 - 40) return {};
  const uint8_t *tcp = ip + 40;
  const size_t tcp_header = size_t(tcp[12] >> 4) * 4;
  if (tcp_header < 20 || tcp_header > payload || !(tcp[13] & 2u)) return {};
  Syn s;
  std::memcpy(s.peer.data(), f + 4, s.peer.size());
  std::memcpy(s.source.data(), ip + 8, s.source.size());
  std::memcpy(s.destination.data(), ip + 24, s.destination.size());
  s.source_port = uint16_t((uint16_t(tcp[0]) << 8) | tcp[1]);
  s.destination_port = uint16_t((uint16_t(tcp[2]) << 8) | tcp[3]);
  s.sequence = (uint32_t(tcp[4]) << 24) | (uint32_t(tcp[5]) << 16) |
               (uint32_t(tcp[6]) << 8) | tcp[7];
  s.flags = tcp[13];
  s.qos_sequence = uint16_t((f[22] | (uint16_t(f[23]) << 8)) >> 4);
  return s;
}

inline std::string address(const std::array<uint8_t, 16> &ip) {
  char b[40];
  std::snprintf(b, sizeof(b), "%x:%x:%x:%x:%x:%x:%x:%x",
      (unsigned(ip[0]) << 8) | ip[1], (unsigned(ip[2]) << 8) | ip[3],
      (unsigned(ip[4]) << 8) | ip[5], (unsigned(ip[6]) << 8) | ip[7],
      (unsigned(ip[8]) << 8) | ip[9], (unsigned(ip[10]) << 8) | ip[11],
      (unsigned(ip[12]) << 8) | ip[13], (unsigned(ip[14]) << 8) | ip[15]);
  return b;
}

inline std::string describe(const Syn &s) {
  return "[" + address(s.source) + "]:" + std::to_string(s.source_port) + " -> [" +
         address(s.destination) + "]:" + std::to_string(s.destination_port) +
         " tcp-seq=" + std::to_string(s.sequence) + " flags=" + std::to_string(s.flags) +
         " qos-seq=" + std::to_string(s.qos_sequence);
}

struct Pending {
  unsigned token = 0;
  uint64_t submitted_ms = 0;
  Syn syn;
  bool no_ack = false;
};

// Fixed diagnostic storage; it never blocks TX. Every token reuse (including a
// non-TCP frame) invalidates old metadata so a later completion cannot be
// falsely attributed to that old SYN. Hash collisions only lose diagnostics.
class PendingTable {
 public:
  static constexpr size_t kSlots = 64;
  static constexpr uint64_t kTimeoutMs = 10000;

  std::optional<Pending> submit(unsigned token, uint64_t now,
                               std::optional<Syn> syn, bool no_ack) {
    auto &slot = slots_[token % kSlots];
    std::optional<Pending> lost;
    if (slot && (slot->token == token || syn)) {
      lost = std::move(slot);
      slot.reset();
    }
    if (syn) slot = Pending{token, now, *syn, no_ack};
    return lost;
  }

  std::optional<Pending> complete(unsigned token) {
    auto &slot = slots_[token % kSlots];
    if (!slot || slot->token != token) return {};
    auto result = std::move(slot);
    slot.reset();
    return result;
  }

  template <class Report> void expire(uint64_t now, Report report) {
    for (auto &slot : slots_) {
      if (slot && now >= slot->submitted_ms && now - slot->submitted_ms >= kTimeoutMs) {
        report(*slot);
        slot.reset();
      }
    }
  }

  void reset() { for (auto &slot : slots_) slot.reset(); }

 private:
  std::array<std::optional<Pending>, kSlots> slots_{};
};

} // namespace mtk::tcp_trace
