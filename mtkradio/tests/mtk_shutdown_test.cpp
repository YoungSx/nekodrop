// SPDX-License-Identifier: GPL-2.0-only
#include "mtk_shutdown.h"
#include <cassert>
#include <vector>

int main() {
  for (bool idle : {false, true}) {
    for (bool reset : {false, true}) {
      for (bool dma_reset : {false, true}) {
        std::vector<int> operations;
        bool firmware_running = true;
        auto result = mtk::shutdown_radio(
            [&](bool force) {
              assert(!force || !firmware_running);
              operations.push_back(force ? 3 : 1);
              return force ? dma_reset : idle;
            },
            [&] {
              operations.push_back(2);
              if (reset) firmware_running = false;
              return reset;
            });
        assert(operations == (reset ? std::vector<int>{1, 2, 3} : std::vector<int>{1, 2}));
        assert(result.clean() == (idle && reset && dma_reset));
        assert(result.subsystem_reset == reset);
      }
    }
  }
}
