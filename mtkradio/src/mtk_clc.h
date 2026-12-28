// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <optional>
#include <span>
#include <utility>
#include <vector>

namespace mtk {
struct ClcRule {
  std::array<uint8_t, 2> country{}, variant{};
  std::span<const uint8_t> payload;
};
struct ClcTable {
  uint8_t index = 0, type = 0;
  std::vector<ClcRule> rules;
};
inline uint32_t clc_le32(const uint8_t *p) {
  return uint32_t(p[0]) | uint32_t(p[1]) << 8 | uint32_t(p[2]) << 16 | uint32_t(p[3]) << 24;
}
inline std::optional<uint8_t> clc_hardware_type(std::span<const uint8_t> eeprom) {
  if (eeprom.size() < 24) return std::nullopt;
  // mt7921_load_clc keeps hw_encap=0 when the EFUSE block is unprogrammed
  // (-ENODATA). The reference reader checks validity, not the echoed address.
  if (!clc_le32(eeprom.data() + 4)) return uint8_t(0);
  return uint8_t(eeprom[8 + 11] & 1u);
}
// Firmware-owned CLC tables; views remain valid while the firmware bytes live.
inline std::optional<std::vector<ClcTable>> parse_clc(std::span<const uint8_t> bytes) {
  std::vector<ClcTable> tables;
  while (!bytes.empty()) {
    if (bytes.size() < 16) return std::nullopt;
    const size_t length = clc_le32(bytes.data());
    if (length < 16 || length > bytes.size()) return std::nullopt;
    ClcTable table;
    table.index = bytes[4];
    table.type = bytes[7];
    auto rules = bytes.subspan(16, length - 16);
    // mt76 leaves the firmware table's short trailing footer uninterpreted.
    while (rules.size() > 16) {
      const size_t payload = size_t(rules[4]) | size_t(rules[5]) << 8;
      if (payload > rules.size() - 6) return std::nullopt;
      table.rules.push_back({{rules[0], rules[1]}, {rules[2], rules[3]}, rules.subspan(6, payload)});
      rules = rules.subspan(6 + payload);
    }
    tables.push_back(std::move(table));
    bytes = bytes.subspan(length);
  }
  return tables;
}
inline constexpr size_t kClcCommandHeaderBytes = 76;
inline std::optional<std::vector<uint8_t>> clc_command(const ClcTable &table, const ClcRule &rule, uint8_t environment) {
  // mt7921 __mcu_set_clc: no event/DTS capability, no ACPI override, invalid MTCL.
  if (rule.payload.size() > std::numeric_limits<uint16_t>::max() - kClcCommandHeaderBytes)
    return std::nullopt;
  std::vector<uint8_t> command(kClcCommandHeaderBytes + rule.payload.size(), 0);
  command[0] = 1;
  // The firmware consumes the complete request length, including its header.
  command[2] = static_cast<uint8_t>(command.size());
  command[3] = static_cast<uint8_t>(command.size() >> 8);
  command[4] = table.index;
  command[5] = environment;
  command[8] = rule.country[0];
  command[9] = rule.country[1];
  command[10] = rule.variant[0];
  command[11] = rule.variant[1];
  command[13] = 0xff;
  std::copy(rule.payload.begin(), rule.payload.end(), command.begin() + kClcCommandHeaderBytes);
  return command;
}
} // namespace mtk
