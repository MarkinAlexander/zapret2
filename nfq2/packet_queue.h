/*
 * zapret2 fork patches : hw fastpath TLS reasm fix, dry-run optimization,
 * fake-snat (keenetic NDM NAT fix)
 * Copyright (c) 2026 Alexander Markin <sashamarkin@yandex.ru>
 * Developed for the zator project : https://github.com/AloofLibra/zator
 *
 * The fork modifications in this file are free software : you can redistribute
 * them and/or modify them under the terms of the GNU General Public License as
 * published by the Free Software Foundation, either version 3 of the License,
 * or (at your option) any later version (SPDX : GPL-3.0-or-later).
 *
 * The underlying zapret2 code in this file is MIT licensed :
 * Copyright (c) 2016-2026 bol-van, see docs/LICENSE.txt
 */

#pragma once

#include <inttypes.h>
#include <stdbool.h>
#include <sys/queue.h>
#include <net/if.h>
#include <sys/socket.h>

#include "conntrack_base.h"

struct rawpacket
{
	struct sockaddr_storage dst;
	char ifin[IFNAMSIZ], ifout[IFNAMSIZ];
	uint32_t fwmark_orig;
	uint32_t fwmark;
	size_t len, len_payload;
	uint8_t *packet;
	t_ctrack_positions tpos;
	bool tpos_present;
	bool server_side;		// true = reasm of packets from the server side
	bool suppress_replay_send;	// fastpath workaround: first reasm fragment replaced in-flight with ACK-only, never resend it on replay
	TAILQ_ENTRY(rawpacket) next;
};
TAILQ_HEAD(rawpacket_tailhead, rawpacket);

struct rawpacket_queue
{
	struct rawpacket_tailhead q;
	unsigned int max_packets;
};

void rawpacket_queue_init(struct rawpacket_queue *q, unsigned int max_packets);
void rawpacket_queue_destroy(struct rawpacket_queue *q);
bool rawpacket_queue_empty(const struct rawpacket_queue *q);
unsigned int rawpacket_queue_count(const struct rawpacket_queue *q);
struct rawpacket *rawpacket_queue(struct rawpacket_queue *q,const struct sockaddr_storage* dst,uint32_t fwmark_orig,uint32_t fwmark,const char *ifin,const char *ifout,const void *data,size_t len,size_t len_payload,const t_ctrack_positions *tpos,bool server_side);
struct rawpacket *rawpacket_dequeue(struct rawpacket_queue *q);
void rawpacket_free(struct rawpacket *rp);
