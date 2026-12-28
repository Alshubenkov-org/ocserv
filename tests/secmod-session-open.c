/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "config.h"
#include "vpn.h"
#include "sec-mod.h"
#include "sec-mod-acct.h"
#include "sec-mod-sup-config.h"
#include <inttypes.h>

static unsigned int replies;
static uint64_t reply_id;
static int reply_result;

static unsigned int reservations;
static unsigned int credits;
static bool allow_reservation;

/* Refuse fresh credits when testing saturation, including during takeover
 * of an already reserved Start. Synchronous opens never consult this hook. */
bool sec_mod_open_reserve(sec_mod_st *sec)
{
	reservations++;
	if (!allow_reservation)
		return false;
	credits++;
	return true;
}

/* Each asynchronous admission releases exactly the credit it acquired. */
void sec_mod_open_release(sec_mod_st *sec)
{
	if (credits != 1) {
		fprintf(stderr, "FAIL: releasing credit with %u held\n",
			credits);
		exit(1);
	}
	credits--;
}

/* The client database can tear down expired entries. This fixture has no
 * pending worker authentication to cancel. */
void sec_mod_pending_cancel(sec_mod_conn_st *conn)
{
	if (conn != NULL) {
		fprintf(stderr,
			"FAIL: unexpected pending worker authentication\n");
		exit(1);
	}
}

/* Forward handler diagnostics to the test log. */
void _seclog(const sec_mod_st *sec, int priority, const char *fmt, ...)
{
	va_list args;
	va_start(args, fmt);
	vfprintf(stderr, fmt, args);
	va_end(args);
	fputc('\n', stderr);
}

/* Record every reply and the latest admission's correlation and status.
 * Non-admission replies still count, but have a different protobuf layout. */
int sec_mod_send_msg(sec_mod_st *sec, int fd, uint8_t cmd, const void *msg,
		     pack_size_func size, pack_func pack)
{
	const SecmSessionReplyMsg *reply = msg;
	replies++;
	if (fd == sec->cmd_fd && cmd == CMD_SECM_SESSION_REPLY &&
	    reply->has_request_id) {
		reply_id = reply->request_id;
		reply_result = reply->reply;
	}
	return 0;
}

/* Distinguish rejection of the IPC command (no reply) from a valid
 * admission request whose SID is missing from the empty client database. */
static void check_open(sec_mod_st *sec, int fd, bool has_id, uint64_t id,
		       int expected)
{
	uint8_t sid[SID_SIZE] = { 0 };
	SecmSessionOpenMsg req = SECM_SESSION_OPEN_MSG__INIT;
	int ret;
	req.sid.data = sid;
	req.sid.len = sizeof(sid);
	req.has_request_id = has_id;
	req.request_id = id;
	replies = 0;
	reply_id = 0;
	ret = handle_secm_session_open_cmd(sec, fd, &req);
	if (ret != expected || replies != (expected == 0) ||
	    (expected == 0 &&
	     (reply_id != id || reply_result != AUTH__REP__FAILED))) {
		fprintf(stderr,
			"FAIL: %s open, has_id=%d id=%" PRIu64
			": ret=%d (expected %d), replies=%u reply_id=%" PRIu64
			"\n",
			fd == sec->cmd_fd ? "async" : "sync", has_id, id, ret,
			expected, replies, reply_id);
		exit(1);
	}
}

/* A full credit window must reject admission before reaching the backend. */
static int unexpected_start(void *ctx, struct ev_loop *loop,
			    const common_acct_info_st *info, const void *sid,
			    unsigned int size, void (*complete)(void *, int),
			    void *data, void **session)
{
	abort();
}

/* Exercise the actual admission handler, including the failed protobuf
 * reply and the cookie state retained for a later attempt. */
static void check_full_window(sec_mod_st *sec)
{
	ReloadableConfig config = RELOADABLE_CONFIG__INIT;
	vhost_cfg_st host = { .config = &config };
	acct_mod_st backend = { .open_session_async = unexpected_start };
	SecmSessionOpenMsg req = SECM_SESSION_OPEN_MSG__INIT;
	client_entry_st *e = new_client_entry(sec, &host, NULL, 123);
	if (e == NULL)
		exit(1);
	host.static_config.acct.amod = &backend;
	e->status = PS_AUTH_COMPLETED;
	e->exptime = -1;
	req.sid.data = e->sid;
	req.sid.len = sizeof(e->sid);
	req.has_request_id = 1;
	req.request_id = UINT64_C(0x100000002);
	replies = reservations = 0;
	if (handle_secm_session_open_cmd(sec, sec->cmd_fd, &req) < 0 ||
	    reservations != 1 || replies != 1 || reply_id != req.request_id ||
	    e->pending_acct || e->acct_session || e->session_is_open ||
	    e->in_use || e->status != PS_AUTH_COMPLETED) {
		fprintf(stderr,
			"FAIL: full Start window did not deny only this open\n");
		exit(1);
	}
	/* Remove the entry before its test vhost leaves scope. */
	del_client_entry(sec, e);
}

/* A reconnect can lose its worker while the previous tunnel still carries
 * traffic. Only the actual worker close may roll its counters into history. */
static void check_abandoned_close(sec_mod_st *sec)
{
	ReloadableConfig config = RELOADABLE_CONFIG__INIT;
	vhost_cfg_st host = { .config = &config };
	SecmSessionCloseMsg close = SECM_SESSION_CLOSE_MSG__INIT;
	client_entry_st *e = new_client_entry(sec, &host, NULL, 123);
	if (e == NULL) {
		fprintf(stderr, "FAIL: could not create roaming session\n");
		exit(1);
	}
	e->status = PS_AUTH_COMPLETED;
	e->session_is_open = 1;
	e->in_use = 2;
	e->stats.bytes_in = 30;
	e->stats.bytes_out = 40;
	e->saved_stats.bytes_in = 10;
	e->saved_stats.bytes_out = 20;
	close.sid.data = e->sid;
	close.sid.len = sizeof(e->sid);
	close.has_no_reply = close.no_reply = 1;
	replies = 0;
	/* Only main's asynchronous connection can relinquish a late reply. */
	if (handle_secm_session_close_cmd(sec, sec->cmd_fd_sync, &close) !=
		    ERR_BAD_COMMAND ||
	    replies || e->in_use != 2) {
		fprintf(stderr,
			"FAIL: synchronous channel accepted a reference-only close\n");
		exit(1);
	}
	if (handle_secm_session_close_cmd(sec, sec->cmd_fd, &close) != 0 ||
	    replies || e->in_use != 1 || e->acct_info.id != 123 ||
	    e->stats.bytes_in != 30 || e->stats.bytes_out != 40 ||
	    e->saved_stats.bytes_in != 10 || e->saved_stats.bytes_out != 20) {
		fprintf(stderr,
			"FAIL: abandoned open changed live accounting "
			"(live=%" PRIu64 "/%" PRIu64 ", saved=%" PRIu64
			"/%" PRIu64 ")\n",
			e->stats.bytes_in, e->stats.bytes_out,
			e->saved_stats.bytes_in, e->saved_stats.bytes_out);
		exit(1);
	}

	/* The real worker supplies cumulative final values, including bytes
	 * already reported by its previous Interim. Count those bytes once. */
	close.has_no_reply = close.no_reply = 0;
	close.has_bytes_in = close.has_bytes_out = 1;
	close.bytes_in = 35;
	close.bytes_out = 48;
	if (handle_secm_session_close_cmd(sec, sec->cmd_fd_sync, &close) < 0 ||
	    replies != 1 || e->in_use != 0 || e->saved_stats.bytes_in != 45 ||
	    e->saved_stats.bytes_out != 68) {
		fprintf(stderr,
			"FAIL: final worker totals should be 45/68, got "
			"%" PRIu64 "/%" PRIu64 "\n",
			e->saved_stats.bytes_in, e->saved_stats.bytes_out);
		exit(1);
	}
	/* Release the retained cookie and the hash table's backing allocation
	 * while the entry's test vhost and configuration are still alive. */
	sec_mod_client_db_deinit(sec);
}

/* A delayed backend exposes only the public completion contract. The test
 * never reads pending_acct's private representation or timer. */
static void (*start_complete)(void *, int);
static void *start_data;
static unsigned int starts, stops;

/* Model a supplemental policy or read failure through the public module
 * interface; production file/group precedence is covered by the TLS test. */
static int policy_override;
static int held_config(ReloadableConfig *config, client_entry_st *entry,
		       SecmSessionReplyMsg *reply, void *pool)
{
	if (policy_override == -2)
		return -1;
	if (policy_override >= 0) {
		reply->config->has_deny_roaming = 1;
		reply->config->deny_roaming = policy_override;
	}
	return 0;
}

/* Retain the completion until the test acknowledges or fails this Start. */
static int held_start(void *ctx, struct ev_loop *loop,
		      const common_acct_info_st *info, const void *sid,
		      unsigned int size, void (*complete)(void *, int),
		      void *data, void **session)
{
	starts++;
	start_complete = complete;
	start_data = data;
	*session = &starts;
	return ERR_AUTH_PENDING;
}

/* Closing consumes the backend handle and prevents subsequent completion. */
static void held_stop(void *ctx, const common_acct_info_st *info,
		      stats_st *stats, unsigned int reason, bool shutdown)
{
	stops++;
	start_complete = NULL;
	start_data = NULL;
}

/* Repeated replacement must neither duplicate Start nor let a stale cancel
 * invalidate the new owner. Exercise success, failure and current-owner cancel. */
static void check_pending_replacement(sec_mod_st *sec, unsigned int outcome)
{
	ReloadableConfig config = RELOADABLE_CONFIG__INIT;
	vhost_cfg_st host = { .config = &config };
	acct_mod_st backend = { .open_session_async = held_start,
				.close_session_async = held_stop };
	SecmSessionOpenMsg req = SECM_SESSION_OPEN_MSG__INIT;
	SecmSessionCloseMsg close = SECM_SESSION_CLOSE_MSG__INIT;
	struct config_mod_st config_module = { .get_sup_config = held_config };
	uint64_t owner;
	client_entry_st *e = new_client_entry(sec, &host, NULL, 123);
	if (e == NULL)
		exit(1);
	host.static_config.acct.amod = &backend;
	config.predictable_ips = 1;
	config.cookie_timeout = 30;
	e->status = PS_AUTH_COMPLETED;
	e->exptime = -1;
	req.sid.data = close.sid.data = e->sid;
	req.sid.len = close.sid.len = sizeof(e->sid);
	req.has_request_id = 1;
	req.request_id = UINT64_C(0x100000010);
	strcpy(e->acct_info.remote_ip, "192.0.2.1");
	req.remote_ip = "192.0.2.1";
	close.has_cancel_request_id = 1;
	close.has_no_reply = close.no_reply = 1;
	starts = stops = replies = reservations = 0;
	allow_reservation = true;
	if (handle_secm_session_open_cmd(sec, sec->cmd_fd, &req) < 0 ||
	    starts != 1 || replies || credits != 1)
		goto fail;
	owner = req.request_id;

	/* Missing addresses, policy denials and configuration failures reject
	 * only the new ID. Even its later cancellation cannot consume Start. */
	if (outcome == 0) {
		host.config_module = &config_module;
		for (unsigned int i = 0; i < 4; i++) {
			req.request_id++;
			req.remote_ip = i == 0 ? NULL : "192.0.2.2";
			req.ipv4 = "192.0.2.99";
			config.deny_roaming = i < 2;
			policy_override = i == 3 ? -2 : (i == 2 ? 1 : -1);
			if (handle_secm_session_open_cmd(sec, sec->cmd_fd,
							 &req) < 0 ||
			    replies != 1 || reply_id != req.request_id ||
			    reply_result != AUTH__REP__FAILED || starts != 1 ||
			    stops || credits != 1 || !e->pending_acct ||
			    e->acct_info.ipv4[0] || e->in_use ||
			    e->status != PS_AUTH_COMPLETED)
				goto fail;
			close.cancel_request_id = req.request_id;
			if (handle_secm_session_close_cmd(sec, sec->cmd_fd,
							  &close) < 0 ||
			    stops || !e->pending_acct || replies != 1)
				goto fail;
			replies = 0;
		}
		/* An explicit allow overrides the global deny for both takeovers. */
		policy_override = 0;
		config.deny_roaming = 1;
		req.ipv4 = NULL;
	}

	/* Saturation cannot reject takeover: it needs no additional credit.
	 * Each old request gets one failure and its subsequent cancel is inert. */
	allow_reservation = false;
	for (unsigned int i = 0; i < 2; i++) {
		close.cancel_request_id = owner;
		req.request_id++;
		if (handle_secm_session_open_cmd(sec, sec->cmd_fd, &req) < 0 ||
		    replies != i + 1 || reply_id != close.cancel_request_id ||
		    reply_result != AUTH__REP__FAILED || starts != 1 || stops ||
		    reservations != 1 || credits != 1 || e->in_use ||
		    !e->pending_acct)
			goto fail;
		if (handle_secm_session_close_cmd(sec, sec->cmd_fd, &close) <
			    0 ||
		    stops || replies != i + 1 || !e->pending_acct)
			goto fail;
		owner = req.request_id;
	}

	/* Failure or cancellation must answer the current ID without granting
	 * a reference. Success grants exactly one reference, not one per open. */
	if (outcome == 2) {
		close.cancel_request_id = req.request_id;
		if (handle_secm_session_close_cmd(sec, sec->cmd_fd, &close) < 0)
			goto fail;
	} else {
		start_complete(start_data, outcome ? ERR_AUTH_UNAVAILABLE : 0);
	}
	if (replies != 3 || reply_id != req.request_id || credits ||
	    e->pending_acct || starts != 1 ||
	    reply_result != (outcome ? AUTH__REP__FAILED : AUTH__REP__OK) ||
	    e->in_use != (outcome == 0) || stops != (outcome != 0))
		goto fail;
	/* Entry teardown sends the final Stop only for successful admission. */
	del_client_entry(sec, e);
	if (stops == 1)
		return;
fail:
	fprintf(stderr,
		"FAIL: pending replacement outcome=%u: replies=%u id=%" PRIu64
		" result=%d starts=%u stops=%u credits=%u reservations=%u\n",
		outcome, replies, reply_id, reply_result, starts, stops,
		credits, reservations);
	exit(1);
}

int main(void)
{
	sec_mod_st *sec = talloc_zero(NULL, sec_mod_st);
	const uint64_t id = UINT64_C(0x100000001);
	if (sec == NULL || !sec_mod_client_db_init(sec)) {
		fprintf(stderr,
			"FAIL: could not initialize test client database\n");
		return 1;
	}
	/* The send double distinguishes the two logical channel descriptors. */
	sec->cmd_fd = 1;
	sec->cmd_fd_sync = 2;
	/* Pending admission owns real libev timers even with a held backend. */
	sec->loop = ev_loop_new(0);
	check_open(sec, sec->cmd_fd_sync, false, 0, ERR_BAD_COMMAND);
	check_open(sec, sec->cmd_fd_sync, true, id, ERR_BAD_COMMAND);
	check_open(sec, sec->cmd_fd, false, 0, ERR_BAD_COMMAND);
	check_open(sec, sec->cmd_fd, true, 0, ERR_BAD_COMMAND);
	check_open(sec, sec->cmd_fd, true, id, 0);
	check_full_window(sec);
	/* Each outcome must balance the same Start, credit and reference. */
	for (unsigned int i = 0; i < 3; i++)
		check_pending_replacement(sec, i);
	check_abandoned_close(sec);
	ev_loop_destroy(sec->loop);
	talloc_free(sec);
	return 0;
}
