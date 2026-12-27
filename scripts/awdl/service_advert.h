/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef NEKODROP_SERVICE_ADVERT_H
#define NEKODROP_SERVICE_ADVERT_H
#include <stddef.h>
#include <stdint.h>

#define SERVICE_ADVERT_SLOTS 8
#define SERVICE_ADVERT_NAME_MAX 255
#define SERVICE_ADVERT_RECORD_MAX 768
struct service_advert_record {
	uint8_t name[SERVICE_ADVERT_NAME_MAX];
	uint8_t wire[SERVICE_ADVERT_RECORD_MAX];
	uint16_t name_length, wire_length;
	uint8_t type, hash;
	uint64_t expires_us;
};
/* Owned by one WLAN connection; used only by its event-loop thread. */
struct service_advert {
	struct service_advert_record records[SERVICE_ADVERT_SLOTS];
	uint8_t mac[6];
	uint16_t update_indicator;
};
/* Observe our existing mDNS responses. Invalid packets never change the cache. */
int service_advert_observe(struct service_advert *cache, const uint8_t *frame,
			   size_t length, uint64_t now_us);
/* Mirror leased AirDrop records in MIFs and their service map in PSFs/MIFs.
 * Leave the original frame untouched if it has FCS, malformed TLVs or no room. */
size_t service_advert_append(struct service_advert *cache, uint8_t *frame,
			    size_t length, size_t capacity, uint64_t now_us);
#endif
