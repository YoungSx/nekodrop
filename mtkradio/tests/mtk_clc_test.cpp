// SPDX-License-Identifier: GPL-2.0-only
#include "mtk_clc.h"
#include <cassert>

int main() {
  std::array<uint8_t, 24> eeprom{};
  assert(mtk::clc_hardware_type(eeprom) == 0); // Native -ENODATA fallback.
  eeprom[4] = 1;
  eeprom[19] = 1;
  assert(mtk::clc_hardware_type(eeprom) == 1);
  eeprom[19] = 2;
  assert(mtk::clc_hardware_type(eeprom) == 0);
  assert(!mtk::clc_hardware_type(std::span(eeprom).first(23)));
  std::vector<uint8_t> firmware(16 + 26 + 12, 0);
  firmware[0] = static_cast<uint8_t>(firmware.size());
  firmware[5] = 1;
  firmware[6] = 1;
  firmware[16] = 'C'; firmware[17] = 'N';
  firmware[18] = '-'; firmware[19] = 'B';
  firmware[20] = 20;
  for (size_t i = 0; i < 20; ++i) firmware[22 + i] = static_cast<uint8_t>(i + 1);
  const auto tables = mtk::parse_clc(firmware);
  assert(tables && tables->size() == 1 && tables->front().rules.size() == 1);
  const auto &table = tables->front();
  const auto &rule = table.rules.front();
  assert(rule.country[0] == 'C' && rule.country[1] == 'N');
  const auto command = mtk::clc_command(table, rule, 0);
  assert(command && command->size() == 96 && (*command)[0] == 1 && (*command)[4] == 0);
  assert((*command)[2] == 96 && (*command)[3] == 0); // Native __mcu_set_clc wire length.
  assert((*command)[8] == 'C' && (*command)[9] == 'N' && (*command)[10] == '-' && (*command)[11] == 'B');
  assert((*command)[13] == 0xff && (*command)[76] == 1 && (*command)[95] == 20);
  for (size_t i = 14; i < 76; ++i) assert((*command)[i] == 0);
  std::vector<uint8_t> large_payload(512, 0x5a); // An observed CN rule uses both length bytes.
  auto large_rule = rule;
  large_rule.payload = large_payload;
  const auto large_command = mtk::clc_command(table, large_rule, 0);
  assert(large_command && large_command->size() == 588);
  assert((*large_command)[2] == 0x4c && (*large_command)[3] == 0x02);
  large_payload.resize(65535 - mtk::kClcCommandHeaderBytes);
  large_rule.payload = large_payload;
  const auto max_command = mtk::clc_command(table, large_rule, 0);
  assert(max_command && (*max_command)[2] == 0xff && (*max_command)[3] == 0xff);
  large_payload.push_back(0);
  large_rule.payload = large_payload;
  assert(!mtk::clc_command(table, large_rule, 0));
  for (size_t i = 0; i < firmware.size(); ++i)
    assert(!mtk::parse_clc(std::span(firmware).first(i)) || i == 0);
  firmware[20] = 255;
  assert(!mtk::parse_clc(firmware));
  firmware[20] = 20;
  firmware.insert(firmware.end(), 16, 0); // Invalid second table fails atomically.
  assert(!mtk::parse_clc(firmware));
}
