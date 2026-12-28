// SPDX-License-Identifier: GPL-2.0-only
#undef NDEBUG
#include "mtk_recovery.h"
#include <cassert>
#include <initializer_list>

struct Registers {
  uint32_t dma;
  bool io_failed = false;
  bool cleanup_succeeds = true;
  unsigned clears = 0;
  uint32_t dma_config() { return dma; }
  bool failed() const { return io_failed; }
  bool clear_close_ops() {
    ++clears;
    if (!cleanup_succeeds) io_failed = true;
    return cleanup_succeeds;
  }
};

int main() {
  using namespace mtk;
  for (const uint32_t dma : {MT_WFDMA0_GLO_CFG_TX_DMA_EN, MT_WFDMA0_GLO_CFG_RX_DMA_EN,
                            MT_WFDMA0_GLO_CFG_TX_DMA_BUSY, MT_WFDMA0_GLO_CFG_RX_DMA_BUSY}) {
    Registers regs{dma};
    assert(verify_recovery_cleanup(regs) == RecoveryCleanup::DmaActive);
    assert(regs.clears == 0);
  }
  for (const uint32_t dma : {0xffffffffu, 0xdeadfeedu}) {
    Registers regs{dma};
    assert(verify_recovery_cleanup(regs) == RecoveryCleanup::Unreadable);
    assert(regs.clears == 0);
  }
  Registers failed_read{0, true};
  assert(verify_recovery_cleanup(failed_read) == RecoveryCleanup::RegisterIo);
  assert(failed_read.clears == 0);
  Registers failed_cleanup{0, false, false};
  assert(verify_recovery_cleanup(failed_cleanup) == RecoveryCleanup::CloseOpsFailed);
  assert(failed_cleanup.clears == 1);
  Registers recovered{MT_WFDMA0_GLO_CFG_CLK_GAT_DIS};
  assert(verify_recovery_cleanup(recovered) == RecoveryCleanup::Verified);
  assert(recovered.clears == 1);
}
