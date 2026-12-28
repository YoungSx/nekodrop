// SPDX-License-Identifier: GPL-2.0-only
#pragma once

namespace mtk {

struct ShutdownResult {
  bool dma_idle = false;
  bool subsystem_reset = false;
  bool dma_reset = false;

  bool clean() const { return dma_idle && subsystem_reset && dma_reset; }
};

// Quiesce DMA without resetting its logic while RAM firmware is still running.
// The subsystem reset returns firmware to ROM before DMA logic is reset.
template <class StopDma, class ResetSubsystem>
ShutdownResult shutdown_radio(StopDma stop_dma, ResetSubsystem reset_subsystem) {
  ShutdownResult result;
  result.dma_idle = stop_dma(false);
  result.subsystem_reset = reset_subsystem();
  if (result.subsystem_reset) result.dma_reset = stop_dma(true);
  return result;
}

} // namespace mtk
