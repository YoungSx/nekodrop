// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <vector>

namespace mtk {
// Connac2 GET_TXPWR, as defined by mt76 mt7921/mcu.h and mt7921.h.
// The three firmware tables are user, EEPROM, and MAC; each contains a
// channel byte followed by 161 per-rate power limits in half-dBm units.
struct TxPowerInfo {
  static constexpr size_t kRates = 161;
  static constexpr size_t kTables = 3;
  uint8_t channel = 0;
  struct Table {
    uint8_t channel = 0;
    std::array<int16_t, kRates> rates{};
  };
  std::array<Table, kTables> tables{};
};

inline std::optional<TxPowerInfo> parse_txpower_event(std::span<const uint8_t> payload) {
  constexpr size_t kHeader = 4, kChannelHeader = 4;
  constexpr size_t kTableBytes = TxPowerInfo::kRates + 1;
  constexpr size_t kEventBytes = kHeader + kChannelHeader + TxPowerInfo::kTables * kTableBytes;
  // Request/response version 0 is the only wire layout understood here.
  if (payload.size() < kEventBytes || payload[0] != 0) return std::nullopt;
  TxPowerInfo info;
  info.channel = payload[kHeader];
  for (size_t i = 0; i < info.tables.size(); ++i) {
    const size_t start = kHeader + kChannelHeader + i * kTableBytes;
    info.tables[i].channel = payload[start];
    for (size_t rate = 0; rate < TxPowerInfo::kRates; ++rate) {
      const uint8_t value = payload[start + 1 + rate];
      info.tables[i].rates[rate] = value < 128 ? value : static_cast<int16_t>(value) - 256;
    }
  }
  return info;
}

// Restricted real-device comparison, not a general regulatory policy. This
// mirrors mt76's SET_RATE_TX_POWER layout for the active CN 149/80MHz block.
// No channel is tuned here. The caller enforces CN and control channel 149.
inline std::vector<uint8_t> diagnostic_txpower_149() {
  constexpr std::array<uint8_t, 8> channels{149, 151, 153, 155, 157, 159, 161, 165};
  constexpr size_t kHeaderBytes = 44;
  std::vector<uint8_t> request(kHeaderBytes + channels.size() * 162, 0);
  request[4] = static_cast<uint8_t>(channels.size());
  request[5] = 2; // 5GHz.
  request[6] = 1; // Last message in this power-table update.
  request[8] = 'C';
  request[9] = 'N';
  for (size_t i = 0; i < channels.size(); ++i) {
    const size_t start = kHeaderBytes + i * 162;
    request[start] = channels[i];
    for (size_t rate = 0; rate < 161; ++rate)
      request[start + 1 + rate] = rate < 4 ? 127 : 30; // CCK unused; 15 dBm ceiling.
  }
  return request;
}
} // namespace mtk
