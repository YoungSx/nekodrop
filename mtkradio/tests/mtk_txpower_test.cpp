// SPDX-License-Identifier: GPL-2.0-only
#include "mtk_txpower.h"
#include <cassert>
#include <vector>

int main() {
  // A complete Connac2 event, with distinct tables and unsupported/signed
  // entries. Keeping the categories separate is essential to distinguish
  // a host limit from EEPROM calibration and the power firmware applies.
  std::vector<uint8_t> event(4 + 4 + 3 * 162, 0);
  event[4] = 149;
  for (size_t table = 0; table < 3; ++table) {
    const size_t start = 8 + table * 162;
    event[start] = 149;
    for (size_t rate = 0; rate < 161; ++rate) event[start + 1 + rate] = 40 - 4 * table;
  }
  event[8 + 1 + 4] = 127; // OFDM 6 Mbps unavailable, not 63.5 dBm.
  event[8 + 2 * 162 + 1 + 4] = 246; // -5 dBm.
  auto power = mtk::parse_txpower_event(event);
  assert(power && power->channel == 149);
  assert(power->tables[0].channel == 149 && power->tables[0].rates[4] == 127);
  assert(power->tables[1].rates[4] == 36);
  assert(power->tables[2].rates[4] == -10);
  assert(power->tables[2].rates[160] == 32);
  for (size_t size = 0; size < event.size(); ++size)
    assert(!mtk::parse_txpower_event(std::span(event).first(size)));
  event[0] = 1;
  assert(!mtk::parse_txpower_event(event));
  event[0] = 0;
  event.push_back(0); // Transport padding does not shift category offsets.
  assert(mtk::parse_txpower_event(event));
}
