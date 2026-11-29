/* $Id: rc_pcap.c,v 1.10 2008/02/05 09:09:04 mk Exp $ */

/*
 * Copyright (C) 2005 WIDE Project.
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. Neither the name of the project nor the names of its contributors
 *    may be used to endorse or promote products derived from this software
 *    without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE PROJECT AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE PROJECT OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 */

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include <sys/types.h>
#include <sys/time.h>
#include <sys/stat.h>
#include <sys/socket.h>

#include <net/if.h>

#ifdef HAVE_NET_ETHERNET_H
#include <net/ethernet.h>
#else
#include <net/dlt.h>
#include <net/ethertypes.h>
#include <net/if_ether.h>
#endif
#include <netinet/in_systm.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/ip6.h>
#include <netinet/udp.h>

/* glibc only defines the BSD IPV6_VERSION from 2.39 on (jammy/bookworm
 * lack it); the version is the high nibble of the first byte (PC-01). */
#ifndef IPV6_VERSION
#define IPV6_VERSION	0x60
#endif

#include <stdlib.h>
#include <unistd.h>
#include <pcap.h>

#include "racoon.h"

static FILE *fp = NULL;
static const char *dump_file = NULL;
static const char *dump_mode = NULL;

/*
 * HERMES_PCAP_OUTPUT_SOURCE_NOTES PC-04/PC-05: the capture is written by
 * this file, not through a pcap_dumper_t (pcap_dump() takes a dumper
 * handle, and treating a FILE * as one relies on libpcap's private
 * representation).  The format contract is classic libpcap 2.4 in host
 * byte order, microsecond timestamps, DLT_EN10MB, snaplen 0xFFFF:
 *   - a new or empty file gets that header;
 *   - a nonempty file is appended to only if its header has the native
 *     magic, version 2.4, link type DLT_EN10MB and a snaplen that is 0
 *     (files written by racoon2 before PC-05) or >= 0xFFFF; anything else
 *     (other byte order, nanosecond magic, pcapng, other link type, short
 *     or malformed header) is refused and nothing is written to it;
 *   - init's fopen mode only decides truncation ("w") or not ("a"); every
 *     push appends, and re-checks the file it opened: a path that was
 *     replaced by an empty file gets a fresh header, a replacement with
 *     an incompatible header is refused.
 * Write and close errors are logged (push has no caller-visible status).
 */
#define RC_PCAP_MAGIC		0xa1b2c3d4
#define RC_PCAP_SNAPLEN		0xFFFF

struct rc_pcap_rec {		/* on-disk record header (32-bit fields) */
	uint32_t ts_sec;
	uint32_t ts_usec;
	uint32_t caplen;
	uint32_t len;
};

static int
rc_pcap_write_header(FILE *f)
{
	struct pcap_file_header hdr;

	memset(&hdr, 0, sizeof(hdr));
	hdr.magic = RC_PCAP_MAGIC;
	hdr.version_major = PCAP_VERSION_MAJOR;
	hdr.version_minor = PCAP_VERSION_MINOR;
	hdr.thiszone = 0;
	hdr.snaplen = RC_PCAP_SNAPLEN;	/* keep caplen <= snaplen (PC-05) */
	hdr.sigfigs = 0;
	hdr.linktype = DLT_EN10MB;
	return fwrite(&hdr, sizeof(hdr), 1, f) == 1 ? 0 : -1;
}

/* 0: header compatible with our records; -1: refuse to append */
static int
rc_pcap_check_header(const char *path)
{
	struct pcap_file_header hdr;
	FILE *f;
	size_t n;

	if ((f = fopen(path, "rb")) == NULL)
		return -1;
	n = fread(&hdr, 1, sizeof(hdr), f);
	fclose(f);
	if (n != sizeof(hdr) ||
	    hdr.magic != RC_PCAP_MAGIC ||
	    hdr.version_major != PCAP_VERSION_MAJOR ||
	    hdr.version_minor != PCAP_VERSION_MINOR ||
	    hdr.linktype != DLT_EN10MB ||
	    (hdr.snaplen != 0 && hdr.snaplen < RC_PCAP_SNAPLEN))
		return -1;
	return 0;
}

/*
 * data: udp payload, not include udp header and lower layer headers
 *
 * PC-06: everything below the UDP payload is synthesized for decoding
 * convenience and is not wire evidence: Ethernet addresses are zero, the
 * IPv4 TTL / IPv6 hop limit is a fixed 64, the IPv4 header checksum is
 * computed over the synthetic header, the UDP checksum is 0 (IPv4 "none";
 * not valid for IPv6), and with ALWAYS_PORT500 both ports read 500 no
 * matter what was used.  Only the payload bytes are what was sent or
 * received.  Headers are built in their own aligned objects and copied
 * into the byte buffer (no misaligned struct access).
 */
static uint16_t
rc_pcap_cksum(const void *p, size_t len)
{
	const uint8_t *b = p;
	uint32_t sum = 0;
	size_t i;

	for (i = 0; i + 1 < len; i += 2)
		sum += (uint32_t)(b[i] << 8 | b[i + 1]);
	if (len & 1)
		sum += (uint32_t)(b[len - 1] << 8);
	while (sum >> 16)
		sum = (sum & 0xffff) + (sum >> 16);
	return htons((uint16_t)~sum);
}

void
rc_pcap_push(struct sockaddr *src, struct sockaddr *dst, rc_vchar_t *data)
{
	struct rc_pcap_rec rec;
	struct stat sb;
	off_t orig = -1;
	size_t n, wlen;
	char rec_hdr[sizeof(struct rc_pcap_rec) + 128];
	char dummy_hdr[128];
	rc_vchar_t *packet = 0;
	/* Build each header in its own (correctly aligned) object and copy
	 * it into the byte buffer: the IP header sits at offset 14 of
	 * dummy_hdr, so writing it through a struct ip / ip6_hdr pointer
	 * there is a misaligned access (UBSan: "member access within
	 * misaligned address ... struct ip6_hdr"). */
	struct ether_header eh, *ehdr = &eh;
	struct ip ip4h, *ip = &ip4h;
	struct ip6_hdr ip6h, *ip6 = &ip6h;
	struct udphdr udph, *udp = &udph;
	int header_len;

	/* create dummy ether/ip header */
	memset(dummy_hdr, 0, sizeof(dummy_hdr));
	memset(&eh, 0, sizeof(eh));
	memset(&ip4h, 0, sizeof(ip4h));
	memset(&ip6h, 0, sizeof(ip6h));
	memset(&udph, 0, sizeof(udph));
	header_len = sizeof(*ehdr);
	switch (src->sa_family) {
	case AF_INET:
		ehdr->ether_type = htons(ETHERTYPE_IP);
		ip->ip_hl = sizeof(*ip) >> 2;
		ip->ip_v = IPVERSION;
		ip->ip_len = htons(sizeof(*ip) + sizeof(*udp) + data->l);
		ip->ip_p = IPPROTO_UDP;
		ip->ip_ttl = 64;
		memcpy(&ip->ip_src, rcs_getsaaddr(src), sizeof(ip->ip_src));
		memcpy(&ip->ip_dst, rcs_getsaaddr(dst), sizeof(ip->ip_dst));
		ip->ip_sum = 0;
		ip->ip_sum = rc_pcap_cksum(ip, sizeof(*ip));
		memcpy(&dummy_hdr[header_len], ip, sizeof(*ip));
		header_len += sizeof(*ip);
		break;
	case AF_INET6:
#ifdef __linux__
		ehdr->ether_type = htons(ETH_P_IPV6);
#else
		ehdr->ether_type = htons(ETHERTYPE_IPV6);
#endif
		/* IPv6 version is the HIGH 4 bits of the first byte, so the value
		 * is 0x60 (version 6), NOT a literal 6 (0x06 = version 0).  The
		 * Linux branch previously wrote 6, so the synthetic header did
		 * not decode as IPv6 (PC-01). */
		ip6->ip6_vfc = IPV6_VERSION;
		ip6->ip6_plen = htons(sizeof(*udp) + data->l);
		ip6->ip6_nxt = IPPROTO_UDP;
		ip6->ip6_hlim = 64;
		memcpy(&ip6->ip6_src, rcs_getsaaddr(src), sizeof(ip6->ip6_src));
		memcpy(&ip6->ip6_dst, rcs_getsaaddr(dst), sizeof(ip6->ip6_dst));
		memcpy(&dummy_hdr[header_len], ip6, sizeof(*ip6));
		header_len += sizeof(*ip6);
		break;
	default:
		plog(PLOG_INTERR, PLOGLOC, 0,
		    "unknown protocol %d\n", src->sa_family);
		return;
	}
	memcpy(dummy_hdr, ehdr, sizeof(*ehdr));
#ifdef __linux__
#ifdef ALWAYS_PORT500
	udp->source = 500;
	udp->source = htons(udp->source);
	udp->dest = udp->source;
#else
	udp->source = *rcs_getsaport(src);
	udp->dest = *rcs_getsaport(dst);
#endif
	udp->len = sizeof(*udp) + data->l;
	udp->len = htons(udp->len);
#else
#ifdef ALWAYS_PORT500
	udp->uh_sport = 500;
	udp->uh_sport = htons(udp->uh_sport);
	udp->uh_dport = udp->uh_sport;
#else
	udp->uh_sport = *rcs_getsaport(src);
	udp->uh_dport = *rcs_getsaport(dst);
#endif
	udp->uh_ulen = htons((uint16_t)(sizeof(*udp) + data->l));
#endif
	memcpy(&dummy_hdr[header_len], udp, sizeof(*udp));
	header_len += sizeof(*udp);

	/* Reject a payload that would overflow the 16-bit IP/UDP length
	 * fields, so the recorded lengths stay internally consistent
	 * (PC-02). */
	if (data->l > 0xFFFF - header_len) {
		plog(PLOG_INTERR, PLOGLOC, 0,
		    "payload too large for a UDP pcap record: %d\n",
		    (int)data->l);
		return;
	}

	{
		struct timeval tv;

		(void)gettimeofday(&tv, NULL);
		rec.ts_sec = (uint32_t)tv.tv_sec;
		rec.ts_usec = (uint32_t)tv.tv_usec;
	}
	rec.len = rec.caplen = (uint32_t)(header_len + data->l);

	/* always append the data here */
	if ((fp = fopen(dump_file, "a")) == NULL) {
		plog(PLOG_INTERR, PLOGLOC, 0,
		    "failed writing a data to pcap file %s\n", dump_file);
		return;
	}
	/* PC-05: the path may have been replaced since init */
	if (fstat(fileno(fp), &sb) != 0)
		goto werr;
	orig = sb.st_size;
	if (sb.st_size == 0) {
		if (rc_pcap_write_header(fp) != 0)
			goto werr;
	} else if (rc_pcap_check_header(dump_file) != 0) {
		plog(PLOG_INTERR, PLOGLOC, 0,
		    "pcap file %s is not a compatible capture; "
		    "record dropped\n", dump_file);
		fclose(fp);
		fp = NULL;
		return;
	}

	/* record header + synthetic headers + payload in one write */
	memcpy(rec_hdr, &rec, sizeof(rec));
	memcpy(rec_hdr + sizeof(rec), dummy_hdr, header_len);
	packet = rc_vprepend(data, rec_hdr, sizeof(rec) + header_len);
	if (packet == NULL) {	/* allocation failure (PC-02) */
		fclose(fp);
		fp = NULL;	/* keep the global accurate (PC-03) */
		return;
	}
	n = fwrite(packet->v, 1, packet->l, fp);
	wlen = packet->l;
	rc_vfree(packet);
	if (n != wlen)
		goto werr;
	if (fclose(fp) != 0) {
		fp = NULL;
		goto werr_closed;
	}
	fp = NULL;		/* keep the global accurate (PC-03) */
	return;

    werr:
	fclose(fp);
	fp = NULL;
    werr_closed:
	/* PC-04: drop a partial record so the capture stays parseable */
	if (orig >= 0)
		(void)truncate(dump_file, orig);
	plog(PLOG_INTERR, PLOGLOC, 0,
	    "failed writing a record to pcap file %s\n", dump_file);
}

/*
 * fmode: the second parameter of fopen(3)
 *        this function will open fname with append mode if it is NULL.
 */
int
rc_pcap_init(const char *fname, const char *fmode)
{
	struct stat sb;

	dump_file = fname;
	dump_mode = fmode != NULL ? fmode : "a";

	if (fp) {
		plog(PLOG_INTERR, PLOGLOC, 0, "rc_pcap already opened\n");
		return -1;
	}

	/* make the header when a new dump file is created */
	if ((fp = fopen(dump_file, dump_mode)) == NULL) {
		plog(PLOG_INTERR, PLOGLOC, 0,
		    "fopen failed with %s mode %s\n",
		    dump_file, dump_mode);
		return -1;
	}
	fclose(fp);
	fp = NULL;	/* the global must track an OPEN stream (PC-03) */

	/* need initialization ? */
	if (stat(fname, &sb)) {
		plog(PLOG_INTERR, PLOGLOC, 0, "can not get stat of %s\n",
		    dump_file);
		return -1;
	}
	if (sb.st_size == 0) {
		if ((fp = fopen(dump_file, dump_mode)) == NULL) {
			plog(PLOG_INTERR, PLOGLOC, 0,
			    "fopen failed with %s mode %s\n",
			    dump_file, dump_mode);
			return -1;
		}
		if (rc_pcap_write_header(fp) != 0) {
			plog(PLOG_INTERR, PLOGLOC, 0,
			    "failed writing the header to pcap file %s\n",
			    dump_file);
			fclose(fp);
			fp = NULL;
			return -1;
		}
		if (fclose(fp) != 0) {
			fp = NULL;
			plog(PLOG_INTERR, PLOGLOC, 0,
			    "failed writing the header to pcap file %s\n",
			    dump_file);
			return -1;
		}
		fp = NULL;
	} else if (rc_pcap_check_header(dump_file) != 0) {
		/* PC-05: never append our records to a foreign format */
		plog(PLOG_INTERR, PLOGLOC, 0,
		    "%s exists and is not a native-endian libpcap 2.4 "
		    "DLT_EN10MB capture; refusing to append\n", dump_file);
		return -1;
	}

	return 0;
}

