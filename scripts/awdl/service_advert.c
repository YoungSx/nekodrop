/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "service_advert.h"
#include "frame_fixup.h"
#include <string.h>

static const uint8_t airdrop[] = {8,'_','a','i','r','d','r','o','p',4,'_','t','c','p',5,'l','o','c','a','l',0};
static const uint8_t local[] = {5,'l','o','c','a','l',0};
static uint16_t be16(const uint8_t *p) { return (uint16_t)(p[0] << 8 | p[1]); }
static uint16_t le16(const uint8_t *p) { return (uint16_t)(p[0] | p[1] << 8); }
static void put16(uint8_t *p, size_t n) { p[0]=(uint8_t)n; p[1]=(uint8_t)(n >> 8); }
static uint32_t be32(const uint8_t *p) {
	return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
}
/* Expand ordinary DNS pointers, with bounded work even for cyclic input. */
static int dns_name(const uint8_t *dns, size_t length, size_t at,
		    uint8_t out[SERVICE_ADVERT_NAME_MAX], size_t *used, size_t *next) {
	size_t count=0, end=0;
	for (unsigned hop=0; hop<128 && at<length; ++hop) {
		uint8_t n=dns[at++];
		if (n == 0) {
			if (count == SERVICE_ADVERT_NAME_MAX) return 0;
			out[count++]=0; *used=count; *next=end ? end : at; return 1;
		}
		if ((n & 0xc0) == 0xc0) {
			if (at == length) return 0;
			if (!end) end=at+1;
			at=((size_t)(n & 0x3f) << 8) | dns[at];
			continue;
		}
		if (n > 63 || n > length-at || count+1+n >= SERVICE_ADVERT_NAME_MAX) return 0;
		out[count++]=n; memcpy(out+count,dns+at,n); count+=n; at+=n;
	}
	return 0;
}
/* Use AWDL's fixed dictionary; never copy DNS packet-relative pointers. */
static size_t compress_name(const uint8_t *name, size_t length, uint8_t *out) {
	for (size_t at=0; at<length;) {
		uint8_t dictionary=0;
		if (length-at == sizeof(airdrop) && !memcmp(name+at,airdrop,sizeof(airdrop))) dictionary=7;
		else if (length-at == sizeof(local) && !memcmp(name+at,local,sizeof(local))) dictionary=12;
		if (dictionary) { memcpy(out,name,at); out[at]=0xc0; out[at+1]=dictionary; return at+2; }
		if (name[at] == 0) break;
		at+=1+name[at];
	}
	memcpy(out,name,length); return length;
}
static uint8_t service_hash(const uint8_t *name, size_t length) {
	uint8_t crc=0;
	/* Apple hashes the expanded name plus the zero high byte of the RR type. */
	for (size_t at=0; at<=length; ++at) {
		crc^=at<length ? name[at] : 0;
		for (unsigned bit=0; bit<8; ++bit) crc=(uint8_t)(crc & 0x80 ? (crc << 1)^7 : crc << 1);
	}
	return crc;
}
static int is_airdrop(const uint8_t *name, size_t length) {
	return length>=sizeof(airdrop) && !memcmp(name+length-sizeof(airdrop),airdrop,sizeof(airdrop));
}
static void store_record(struct service_advert *cache, const uint8_t *name, size_t name_len,
			 uint8_t type, const uint8_t *data, size_t data_len,
			 uint32_t ttl, uint64_t now_us) {
	struct service_advert_record *slot=NULL;
	for (unsigned i=0; i<SERVICE_ADVERT_SLOTS; ++i) {
		struct service_advert_record *r=&cache->records[i];
		if (r->wire_length && r->type==type && r->name_length==name_len && !memcmp(r->name,name,name_len)) { slot=r; break; }
	}
	if (!ttl) {
		if (slot) { memset(slot,0,sizeof(*slot)); cache->update_indicator++; }
		return;
	}
	uint8_t wire[SERVICE_ADVERT_RECORD_MAX];
	size_t key=compress_name(name,name_len,wire+5);
	size_t total=3+2+key+1+4+data_len;
	if (total>sizeof(wire)) return;
	wire[0]=2; put16(wire+1,total-3); put16(wire+3,key+1);
	wire[5+key]=type; put16(wire+6+key,data_len); put16(wire+8+key,0);
	memcpy(wire+10+key,data,data_len);
	if (!slot) for (unsigned i=0; i<SERVICE_ADVERT_SLOTS; ++i)
		if (!cache->records[i].wire_length || now_us>=cache->records[i].expires_us) { slot=&cache->records[i]; break; }
	if (!slot) return;
	if (slot->wire_length!=total || memcmp(slot->wire,wire,total)) cache->update_indicator++;
	memcpy(slot->wire,wire,total); slot->wire_length=(uint16_t)total;
	memcpy(slot->name,name,name_len); slot->name_length=(uint16_t)name_len;
	slot->type=type; slot->hash=service_hash(name,name_len);
	/* Renew from real mDNS responses; never keep an abandoned service indefinitely. */
	slot->expires_us=now_us+(uint64_t)(ttl<120 ? ttl : 120)*1000000u;
}
int service_advert_observe(struct service_advert *cache, const uint8_t *frame,
			   size_t length, uint64_t now_us) {
	if (!cache || !frame || length<8) return 0;
	size_t rt=le16(frame+2);
	if (rt<8 || rt>length || length-rt<40) return 0;
	const uint8_t *f=frame+rt;
	if ((f[0]&0x0c)!=8 || (f[1]&0xc3) || (f[10]&1)) return 0;
	size_t header=(f[0]&0x80) ? 26 : 24;
	static const uint8_t llc[]={0xaa,0xaa,3,0,0x17,0xf2};
	if (length-rt<header+16+48 || memcmp(f+header,llc,sizeof(llc))) return 0;
	const uint8_t *awdl=f+header+8;
	if (awdl[0]!=3 || awdl[1]!=4 || awdl[6]!=0x86 || awdl[7]!=0xdd) return 0;
	const uint8_t *ip=awdl+8; size_t available=length-(size_t)(ip-frame);
	if (ip[0]>>4!=6 || ip[6]!=17 || available<48 || be16(ip+4)>available-40) return 0;
	const uint8_t *udp=ip+40; size_t udp_len=be16(udp+4);
	if (be16(udp)!=5353 || be16(udp+2)!=5353 || udp_len<20 || udp_len>be16(ip+4)) return 0;
	const uint8_t *dns=udp+8; size_t dns_len=udp_len-8;
	if (!(be16(dns+2)&0x8000)) return 0;
	unsigned questions=be16(dns+4), records=be16(dns+6)+be16(dns+8)+be16(dns+10);
	if (questions>32 || records>128) return 0;
	struct service_advert staged=*cache;
	if (memcmp(staged.mac,f+10,6)) { memset(&staged,0,sizeof(staged)); memcpy(staged.mac,f+10,6); }
	uint8_t name[SERVICE_ADVERT_NAME_MAX], target[SERVICE_ADVERT_NAME_MAX], data[SERVICE_ADVERT_RECORD_MAX];
	size_t at=12, name_len=0, end=0;
	for (unsigned i=0; i<questions; ++i) {
		if (!dns_name(dns,dns_len,at,name,&name_len,&end) || end>dns_len || dns_len-end<4) return 0;
		at=end+4;
	}
	for (unsigned i=0; i<records; ++i) {
		if (!dns_name(dns,dns_len,at,name,&name_len,&end) || end>dns_len || dns_len-end<10) return 0;
		unsigned type=be16(dns+end), klass=be16(dns+end+2); uint32_t ttl=be32(dns+end+4);
		size_t raw_len=be16(dns+end+8), raw_at=end+10;
		if (raw_len>dns_len-raw_at) return 0;
		at=raw_at+raw_len;
		if ((klass&0x7fff)!=1 || !is_airdrop(name,name_len) || (type!=12 && type!=33 && type!=16)) continue;
		size_t data_len=0, target_len=0;
		if (!ttl) { store_record(&staged,name,name_len,(uint8_t)type,NULL,0,0,now_us); continue; }
		if (type==12 || type==33) {
			size_t fixed=type==33 ? 6 : 0;
			if (raw_len<=fixed || !dns_name(dns,dns_len,raw_at+fixed,target,&target_len,&end) || end!=at) return 0;
			if (fixed) memcpy(data,dns+raw_at,fixed);
			data_len=fixed+compress_name(target,target_len,data+fixed);
		} else {
			if (raw_len>sizeof(data)) continue;
			memcpy(data,dns+raw_at,raw_len); data_len=raw_len;
		}
		store_record(&staged,name,name_len,(uint8_t)type,data,data_len,ttl,now_us);
	}
	if (at!=dns_len) return 0;
	*cache=staged; return 1;
}
size_t service_advert_append(struct service_advert *cache, uint8_t *frame,
			    size_t length, size_t capacity, uint64_t now_us) {
	if (!cache || !frame || length>capacity || length>0x7fffffff) return length;
	int end=0; int start=awdl_action_tlvs(frame,(int)length,&end);
	if (start<0 || end!=(int)length || start<40 || memcmp(cache->mac,frame+start-30,6)) return length;
	uint8_t subtype=frame[start-10];
	if (subtype!=0 && subtype!=3) return length;
	size_t service_at=0, old_size=0;
	for (size_t at=(size_t)start; at<length;) {
		if (length-at<3) return length;
		size_t n=le16(frame+at+1);
		if (n>length-at-3 || frame[at]==2) return length;
		if (frame[at]==6) { if (service_at || n<9) return length; service_at=at; old_size=n+3; }
		at+=3+n;
	}
	if (!service_at) return length;
	uint8_t bloom[32]={0}, params[44]={6}, records[SERVICE_ADVERT_SLOTS*SERVICE_ADVERT_RECORD_MAX];
	size_t records_len=0; unsigned count=0;
	for (unsigned pass=0; pass<3; ++pass) for (unsigned i=0; i<SERVICE_ADVERT_SLOTS; ++i) {
		struct service_advert_record *r=&cache->records[i];
		if (!r->wire_length) continue;
		if (now_us>=r->expires_us) { memset(r,0,sizeof(*r)); cache->update_indicator++; continue; }
		unsigned wanted=pass==0 ? 12 : pass==1 ? 33 : 16;
		if (r->type!=wanted) continue;
		bloom[r->hash>>3]|=(uint8_t)(1u<<(r->hash&7)); count++;
		if (subtype==3) { memcpy(records+records_len,r->wire,r->wire_length); records_len+=r->wire_length; }
	}
	if (!count) return length;
	memcpy(params+3,frame+service_at+3,3); put16(params+6,cache->update_indicator);
	uint32_t mask=0; size_t params_len=12;
	for (unsigned i=0; i<32; ++i) if (bloom[i]) { mask|=(uint32_t)1u<<i; params[params_len++]=bloom[i]; }
	for (unsigned i=0; i<4; ++i) params[8+i]=(uint8_t)(mask>>(8*i));
	put16(params+1,params_len-3);
	size_t new_length=length-old_size+params_len+records_len;
	if (new_length>capacity) return length;
	memmove(frame+service_at+params_len,frame+service_at+old_size,length-service_at-old_size);
	memcpy(frame+service_at,params,params_len);
	memcpy(frame+new_length-records_len,records,records_len);
	return new_length;
}
