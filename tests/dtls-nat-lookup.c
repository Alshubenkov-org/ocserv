/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Test: proc_search_single_ip() shared-NAT disambiguation (|S_dtls U S_cstp| == 1)
 */

#include <config.h>
#include <arpa/inet.h>
#include <assert.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>
#include <talloc.h>

#include "main.h"
#include "proc-search.h"

static void fill_ipv4(struct sockaddr_storage *ss, unsigned int *len,
		      const char *ip, uint16_t port)
{
	struct sockaddr_in *sin = (struct sockaddr_in *)ss;

	memset(ss, 0, sizeof(*ss));
	sin->sin_family = AF_INET;
	sin->sin_port = htons(port);
	assert(inet_pton(AF_INET, ip, &sin->sin_addr) == 1);
	*len = sizeof(struct sockaddr_in);
}

int main(void)
{
	void *pool = talloc_new(NULL);
	main_server_st *s;
	struct proc_st *p1, *p2;
	struct sockaddr_storage query;
	unsigned int qlen = 0;

	assert(pool != NULL);
	s = talloc_zero(pool, main_server_st);
	assert(s != NULL);
	proc_table_init(s);

	p1 = talloc_zero(pool, struct proc_st);
	p2 = talloc_zero(pool, struct proc_st);
	assert(p1 != NULL && p2 != NULL);

	/* Positive: single client in both db_ip and db_dtls_ip with same NAT IP */
	p1->pid = 1001;
	fill_ipv4(&p1->remote_addr, &p1->remote_addr_len, "198.51.100.10",
		  40001);
	fill_ipv4(&p1->dtls_remote_addr, &p1->dtls_remote_addr_len,
		  "198.51.100.10", 40002);
	assert(proc_table_add(s, p1) == 0);

	fill_ipv4(&query, &qlen, "198.51.100.10", 55555);
	assert(proc_search_single_ip(s, &query, qlen) == p1);

	/* Negative: second distinct client behind the same NAT IP (CSTP only)
	 * MUST make proc_search_single_ip() return NULL. */
	p2->pid = 1002;
	fill_ipv4(&p2->remote_addr, &p2->remote_addr_len, "198.51.100.10",
		  40003);
	assert(proc_table_add(s, p2) == 0);

	assert(proc_search_single_ip(s, &query, qlen) == NULL);

	/* Positive: after removing p2, p1 is unique again */
	proc_table_del(s, p2);
	assert(proc_search_single_ip(s, &query, qlen) == p1);

	/* Negative: unknown IP returns NULL */
	fill_ipv4(&query, &qlen, "198.51.100.99", 55555);
	assert(proc_search_single_ip(s, &query, qlen) == NULL);

	proc_table_del(s, p1);
	proc_table_deinit(s);
	talloc_free(pool);
	return 0;
}
