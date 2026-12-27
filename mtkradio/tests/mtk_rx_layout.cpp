// SPDX-License-Identifier: GPL-2.0-only
// Offline layout information for a read-only observer of the installed v3.7.3
// radio. No MtkDevice is constructed and no device/driver API is called.
#include <cstddef>
#include <cstdio>
#include "mtk_base_layout.h"

int main() {
  using Device = mtk::MtkDevice;
  std::printf("{\"deviceSize\":%llu,\"chipId\":%llu,\"channel\":%llu,"
              "\"width\":%llu,\"mac\":%llu,\"dmaRunning\":%llu,\"rxBuffer\":%llu,"
              "\"rxDataRing\":%llu,\"rxMcuRing\":%llu,\"ringBuffers\":%llu}\n",
      static_cast<unsigned long long>(sizeof(Device)),
      static_cast<unsigned long long>(offsetof(Device, _chip_id)),
      static_cast<unsigned long long>(offsetof(Device, _channel)),
      static_cast<unsigned long long>(offsetof(Device, _width_mhz)),
      static_cast<unsigned long long>(offsetof(Device, _mac)),
      static_cast<unsigned long long>(offsetof(Device, _dma_running)),
      static_cast<unsigned long long>(offsetof(Device, _rx_pkt_buf)),
      static_cast<unsigned long long>(offsetof(Device, _rx_data)),
      static_cast<unsigned long long>(offsetof(Device, _rx_mcu)),
      static_cast<unsigned long long>(offsetof(mtk::Ring, bufs)));
}
