/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "service_advert.h"
#include "service_bridge.h"
#include <stdio.h>
#include <string.h>

static unsigned failures;
static const uint8_t mac[]={2,0x11,0x22,0x33,0x44,0x55};
static const uint8_t genre[]={8,'_','a','i','r','d','r','o','p',4,'_','t','c','p',5,'l','o','c','a','l',0};
static const uint8_t instance[]={4,'a','b','c','d',0xc0,12};
static const uint8_t txt[]={10,'f','l','a','g','s','=','1','0','1','9'};
static void expect(int ok,const char *what) { if(!ok) { fprintf(stderr,"FAIL: %s\n",what); failures++; } }
static void be16(uint8_t *p,unsigned n) { p[0]=(uint8_t)(n>>8); p[1]=(uint8_t)n; }
static void be32(uint8_t *p,unsigned n) { p[0]=(uint8_t)(n>>24); p[1]=(uint8_t)(n>>16); p[2]=(uint8_t)(n>>8); p[3]=(uint8_t)n; }
static unsigned read16(const uint8_t *p) { return p[0]*256u+p[1]; }
static size_t rr(uint8_t *dns,size_t at,unsigned type,unsigned ttl,const uint8_t *value,size_t length) {
	be16(dns+at,type); be16(dns+at+2,type==12 ? 1 : 0x8001); be32(dns+at+4,ttl); be16(dns+at+8,(unsigned)length);
	memcpy(dns+at+10,value,length); return at+10+length;
}
/* Compressed PTR/SRV/TXT from the same real mDNS response. */
static size_t mdns(uint8_t *frame,unsigned ttl) {
	memset(frame,0,512); frame[2]=8;
	uint8_t *f=frame+8; f[0]=8; memcpy(f+10,mac,6);
	const uint8_t llc[]={0xaa,0xaa,3,0,0x17,0xf2,8,0}; memcpy(f+24,llc,sizeof(llc));
	f[32]=3; f[33]=4; f[38]=0x86; f[39]=0xdd;
	uint8_t *ip=f+40; ip[0]=0x60; ip[6]=17; ip[7]=255; ip[8]=0xfe; ip[9]=0x80; ip[24]=0xff; ip[25]=2; ip[39]=0xfb;
	uint8_t *udp=ip+40; be16(udp,5353); be16(udp+2,5353); be16(udp+6,0x1234);
	uint8_t *dns=udp+8; be16(dns+2,0x8400); be16(dns+6,3);
	size_t at=12; memcpy(dns+at,genre,sizeof(genre)); at+=sizeof(genre);
	at=rr(dns,at,12,ttl,instance,sizeof(instance));
	size_t instance_at=at; memcpy(dns+at,instance,sizeof(instance)); at+=sizeof(instance);
	const uint8_t srv[]={0,0,0,0,0x22,0x43,2,'p','c',0xc0,26};
	at=rr(dns,at,33,ttl,srv,sizeof(srv));
	dns[at++]=0xc0; dns[at++]=(uint8_t)instance_at;
	at=rr(dns,at,16,ttl,txt,sizeof(txt));
	be16(udp+4,(unsigned)(at+8)); be16(ip+4,(unsigned)(at+8));
	return (size_t)(dns-frame)+at;
}
static size_t action(uint8_t *frame,unsigned subtype) {
	memset(frame,0,4096); frame[2]=8;
	uint8_t *f=frame+8; f[0]=0xd0; memset(f+4,0xff,6); memcpy(f+10,mac,6);
	const uint8_t bssid[]={0,0x25,0,0xff,0x94,0x73}; memcpy(f+16,bssid,6);
	f[24]=0x7f; f[26]=0x17; f[27]=0xf2; f[28]=8; f[29]=0x10; f[30]=(uint8_t)subtype;
	f[40]=6; f[41]=9; return 8+40+12;
}
static unsigned responses(const uint8_t *frame,size_t length) {
	unsigned count=0;
	for(size_t at=48;at+3<=length;) { size_t n=frame[at+1]+frame[at+2]*256u; if(n>length-at-3) return 1000; count+=frame[at]==2; at+=3+n; }
	return count;
}
static int has_bytes(const uint8_t *p,size_t length,const uint8_t *wanted,size_t count) {
	for(size_t i=0;i+count<=length;i++) if(!memcmp(p+i,wanted,count)) return 1;
	return 0;
}
int main(void) {
	uint8_t packet[512], frame[4096], saved[4096], ip[2048];
	struct service_advert cache={0}; size_t n=mdns(packet,4500);
	expect(service_advert_observe(&cache,packet,n,1000000),"accept complete compressed mDNS response");
	/* Native iPhone/iPad captures advertise this shared PTR at hash 158.
	 * Including a second terminating zero would incorrectly put it at 211. */
	expect(cache.records[0].type==12 && cache.records[0].hash==158,
	       "service map agrees with the native AirDrop PTR hash");
	size_t base=action(frame,3), grown=service_advert_append(&cache,frame,base,sizeof(frame),2000000);
	expect(grown>base && responses(frame,grown)==3,"MIF carries all three AirDrop service records");
	/* The bit for hash 158 is byte 19, bit 6 of the 256-bit service map. */
	uint32_t map=(uint32_t)frame[56] | (uint32_t)frame[57]<<8 |
		     (uint32_t)frame[58]<<16 | (uint32_t)frame[59]<<24;
	size_t value=60;
	for(unsigned bit=0;bit<19;bit++) value+=(map>>bit)&1u;
	expect((map&(1u<<19)) && value<grown && (frame[value]&0x40),
	       "compressed service map contains the native AirDrop PTR bit");
	int ip_length=service_bridge_packet(frame,(int)grown,ip);
	expect(ip_length>60 && read16(ip+54)==4,"native service records round-trip to PTR/SRV/AAAA/TXT");
	expect(ip_length>0 && has_bytes(ip,(size_t)ip_length,txt,sizeof(txt)),"TXT flags survive the native encoding");
	const uint8_t port_target[]={0,0,0,0,0x22,0x43,2,'p','c',5,'l','o','c','a','l',0};
	expect(ip_length>0 && has_bytes(ip,(size_t)ip_length,port_target,sizeof(port_target)),"SRV port and compressed target survive the round-trip");
	uint16_t sui=cache.update_indicator;
	expect(service_advert_observe(&cache,packet,n,3000000) && cache.update_indicator==sui,"lease renewal does not invalidate peer service caches");
	base=action(frame,0); grown=service_advert_append(&cache,frame,base,sizeof(frame),4000000);
	expect(grown>base && responses(frame,grown)==0,"PSF carries the service map without duplicating records");
	base=action(frame,3); memcpy(saved,frame,base);
	expect(service_advert_append(&cache,frame,base,base,4000000)==base && !memcmp(frame,saved,base),"insufficient capacity preserves the whole frame");
	struct service_advert prior=cache;
	expect(!service_advert_observe(&cache,packet,n-1,5000000) && !memcmp(&cache,&prior,sizeof(cache)),"truncated response cannot partially change the cache");
	packet[96+12]=0xc0; packet[96+13]=12;
	expect(!service_advert_observe(&cache,packet,n,5000000) && !memcmp(&cache,&prior,sizeof(cache)),"cyclic DNS compression cannot change the cache");
	n=mdns(packet,4500); packet[96+2]=0;
	expect(!service_advert_observe(&cache,packet,n,5000000) && !memcmp(&cache,&prior,sizeof(cache)),"queries are never published as services");
	base=action(frame,3); frame[8+10]^=4; memcpy(saved,frame,base);
	expect(service_advert_append(&cache,frame,base,sizeof(frame),6000000)==base && !memcmp(frame,saved,base),"a rotated MAC cannot advertise another session's cached records");
	n=mdns(packet,0); expect(service_advert_observe(&cache,packet,n,7000000),"accept an mDNS goodbye");
	base=action(frame,3); expect(service_advert_append(&cache,frame,base,sizeof(frame),8000000)==base,"goodbye withdraws all native records");
	n=mdns(packet,1); expect(service_advert_observe(&cache,packet,n,9000000),"accept a short real lease");
	base=action(frame,3); expect(service_advert_append(&cache,frame,base,sizeof(frame),10000000)==base,"expired services disappear without a new mDNS response");
	return failures ? 1 : 0;
}
