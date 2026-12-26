/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef SEC_MOD_TRAFFIC_H
#define SEC_MOD_TRAFFIC_H
#include "sec-mod.h"

void traffic_prepare(unsigned instances);
void traffic_init(sec_mod_st *sec);
void traffic_retry(sec_mod_st *sec);
void traffic_open(sec_mod_st *sec, client_entry_st *entry, uint64_t id);
void traffic_close_connections(sec_mod_st *sec, client_entry_st *entry);
void traffic_report(sec_mod_st *sec, client_entry_st *entry, uint64_t id,
		    uint64_t upload, uint64_t download, bool closed);
int traffic_page(sec_mod_st *sec, void *pool, int fd,
		 const StatsPageRequest *req);
#endif
