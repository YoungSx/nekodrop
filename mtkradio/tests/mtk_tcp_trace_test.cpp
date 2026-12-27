// SPDX-License-Identifier: GPL-2.0-only
#include "mtk_tcp_trace.h"
#include <cassert>
#include <cstdio>
#include <vector>

using namespace mtk::tcp_trace;

static std::vector<uint8_t> syn_frame(bool qos = false) {
  const size_t header = qos ? 26u : 24u;
  std::vector<uint8_t> f(header + 16 + 40 + 24);
  f[0] = qos ? 0x88 : 8;
  f[4] = 0x62;
  static constexpr uint8_t bssid[] = {0, 0x25, 0, 0xff, 0x94, 0x73};
  std::memcpy(f.data() + 16, bssid, sizeof(bssid));
  f[22] = 0x30;
  static constexpr uint8_t wire[] = {0xaa, 0xaa, 3, 0, 0x17, 0xf2, 8, 0,
                                     3, 4, 0, 0, 0, 0, 0x86, 0xdd};
  std::memcpy(f.data() + header, wire, sizeof(wire));
  uint8_t *ip = f.data() + header + 16;
  ip[0] = 0x60; ip[5] = 24; ip[6] = 6;
  ip[8] = ip[24] = 0xfe; ip[9] = ip[25] = 0x80;
  ip[23] = 1; ip[39] = 2;
  uint8_t *tcp = ip + 40;
  tcp[0] = 0xaa; tcp[1] = 0xbb; tcp[2] = 0x22; tcp[3] = 0x42;
  tcp[4] = 1; tcp[5] = 2; tcp[6] = 3; tcp[7] = 4;
  tcp[12] = 0x60; tcp[13] = 2;
  return f;
}

static void parsing_bounds_and_supported_headers() {
  for (bool qos : {false, true}) {
    const auto f = syn_frame(qos);
    for (size_t length = 0; length < f.size(); ++length) assert(!parse(f.data(), length));
    const auto s = parse(f.data(), f.size());
    assert(s && s->source_port == 0xaabb && s->destination_port == 8770);
    assert(s->sequence == 0x01020304 && s->qos_sequence == 3 && s->flags == 2);
    assert(address(s->source) == "fe80:0:0:0:0:0:0:1");
    assert(address(s->destination) == "fe80:0:0:0:0:0:0:2");
  }
  auto f = syn_frame(true);
  f[24] = 0x80; assert(!parse(f.data(), f.size())); // A-MSDU.
  f = syn_frame(); f[1] = 1; assert(!parse(f.data(), f.size())); // Infrastructure.
  f = syn_frame(); f[16] = 1; assert(!parse(f.data(), f.size())); // Other BSSID.
  f = syn_frame(); f[24 + 16 + 6] = 0; assert(!parse(f.data(), f.size())); // Extension header.
  f = syn_frame(); f[24 + 16 + 40 + 12] = 0xf0; assert(!parse(f.data(), f.size()));
  f = syn_frame(); f[24 + 16 + 40 + 13] = 0x10; assert(!parse(f.data(), f.size())); // ACK only.
  f = syn_frame(); f[24 + 16 + 40 + 13] = 0x12;
  assert(parse(f.data(), f.size())->flags == 0x12); // SYN-ACK.
  assert(!parse(nullptr, 200));
}

static void completions_reuse_collisions_and_timeout() {
  const auto f = syn_frame();
  const auto syn = parse(f.data(), f.size());
  PendingTable table;
  assert(!table.submit(42, 100, syn, false));
  assert(!table.complete(43));
  const auto completed = table.complete(42);
  assert(completed && completed->submitted_ms == 100 && !completed->no_ack);
  assert(!table.complete(42)); // Duplicate completion cannot be reused.
  table.submit(42, 200, syn, false);
  assert(table.submit(42, 201, {}, false)); // A non-SYN reused the same hardware token.
  assert(!table.complete(42));
  table.submit(42, 300, syn, true);
  assert(!table.submit(42 + PendingTable::kSlots, 301, {}, false));
  assert(table.complete(42)->no_ack); // A hash collision is not token reuse.
  table.submit(42, 400, syn, false);
  assert(table.submit(42 + PendingTable::kSlots, 401, syn, false));
  assert(!table.complete(42));
  assert(table.complete(42 + PendingTable::kSlots));
  table.submit(42, 500, syn, false);
  size_t expired = 0;
  table.expire(499, [&](const Pending &) { ++expired; });
  table.expire(10499, [&](const Pending &) { ++expired; });
  assert(expired == 0);
  table.expire(10500, [&](const Pending &p) { assert(p.token == 42); ++expired; });
  assert(expired == 1 && !table.complete(42));
  table.submit(42, 10600, syn, false);
  table.reset(); assert(!table.complete(42));
}

int main() {
  parsing_bounds_and_supported_headers();
  completions_reuse_collisions_and_timeout();
  std::puts("mtk_tcp_trace_test: all tests passed");
}
