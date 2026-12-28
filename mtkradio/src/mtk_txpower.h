// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>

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
} // namespace mtk
