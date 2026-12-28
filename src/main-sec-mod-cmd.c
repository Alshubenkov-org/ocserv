/*
 * Copyright (C) 2015-2017 Red Hat, Inc.
 * Copyright (C) 2015-2020 Nikos Mavrogiannopoulos
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */

#include "config.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <sys/select.h>
#include <sys/wait.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <netdb.h>
#include "common/system.h"
#include <errno.h>
#include <limits.h>
#include <sys/ioctl.h>
#include <gnutls/gnutls.h>
#include <gnutls/crypto.h>
#include "tlslib.h"
#include "common/common.h"
#include "str.h"
#include "setproctitle.h"
#include "sec-mod.h"
#include "ip-lease.h"
#include "route-add.h"
#include "ipc.pb-c.h"
#include "script-list.h"
#include "gnulib/cloexec.h"
#include "common/snapshot.h"

#include "vpn.h"
#include "main.h"
#include "main-ban.h"
#include "ip-util.h"
#include "ccan/list/list.h"

#ifdef HAVE_MALLOC_TRIM
#include <malloc.h>
#endif

extern struct snapshot_t *config_snapshot;

static void update_auth_failures(main_server_st *s, uint64_t auth_failures)
{
	if (s->stats.auth_failures + auth_failures < s->stats.auth_failures) {
		mslog(s, NULL, LOG_INFO,
		      "overflow on updating authentication failures; resetting");
		s->stats.auth_failures = 0;
		return;
	}
	s->stats.auth_failures += auth_failures;
	s->stats.total_auth_failures += auth_failures;
}

/* Stop admitting opens when this instance cannot consume queued commands. */
#define MAIN_OPEN_HIGH_WATER 256

struct main_command {
	struct list_node node;
	uint64_t open_id;
	size_t size;
	size_t offset;
	uint8_t bytes[];
};

/* Remove a complete or abandoned frame, erasing the serialized cookie. */
static void command_free(sec_mod_instance_st *instance,
			 struct main_command *cmd)
{
	list_del(&cmd->node);
	instance->command_count--;
	safe_memset(cmd->bytes, 0, cmd->size);
	talloc_free(cmd);
	if (!instance->command_count)
		ev_io_stop(main_loop, &instance->command_writer);
}

/* Drain one frame per writable callback. Partial writes stay at the head
 * so cancellations and other commands can never split the stream frame. */
static int command_write(sec_mod_instance_st *instance)
{
	struct main_command *cmd =
		list_top(&instance->commands, struct main_command, node);
	ssize_t n = send(instance->sec_mod_fd, cmd->bytes + cmd->offset,
			 cmd->size - cmd->offset, MSG_DONTWAIT);
	if (n < 0 &&
	    (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR))
		return 0;
	if (n <= 0)
		return -1;
	cmd->offset += n;
	if (cmd->offset == cmd->size)
		command_free(instance, cmd);
	return 0;
}

/* A broken stream or an undeliverable mandatory control cannot be
 * recovered by sending the next frame. Use main's IPC failure path. */
static void command_error(sec_mod_instance_st *instance)
{
	main_secmod_output_clear(instance);
	instance->server->abnormal_exit = 1;
	mslog(instance->server, NULL, LOG_ERR, "cannot write sec-mod command");
	ev_feed_signal_event(main_loop, SIGTERM);
}

/* Resume the first unfinished frame when sec-mod can read again. */
static void command_ready(EV_P_ ev_io *w, int revents)
{
	sec_mod_instance_st *instance = w->data;
	if (command_write(instance) < 0)
		command_error(instance);
}

/* Stop the watcher and discard any copied cookies during fork/teardown. */
void main_secmod_output_clear(sec_mod_instance_st *instance)
{
	while (instance->command_count)
		command_free(instance, list_top(&instance->commands,
						struct main_command, node));
}

/* New opens stop at the high-water mark. A cancellation or reference release
 * belongs to already accepted work and must still be deliverable through
 * the same FIFO. Refuse fresh admissions until the backlog drains. */
static int main_send_command(sec_mod_instance_st *instance, uint64_t open_id,
			     uint8_t tag, const ProtobufCMessage *msg)
{
	size_t length = protobuf_c_message_get_packed_size(msg);
	struct main_command *cmd;
	if (length > MAX_MSG_SIZE ||
	    (open_id && instance->command_count >= MAIN_OPEN_HIGH_WATER))
		goto fail;
	cmd = talloc_zero_size(instance->server, sizeof(*cmd) + 5 + length);
	if (!cmd)
		goto fail;

	/* Copy the complete command before returning to its temporary owner. */
	uint32_t wire_length = length;
	cmd->open_id = open_id;
	cmd->size = length + 5;
	cmd->bytes[0] = tag;
	memcpy(cmd->bytes + 1, &wire_length, sizeof(wire_length));
	if (protobuf_c_message_pack(msg, cmd->bytes + 5) != length) {
		safe_memset(cmd->bytes, 0, cmd->size);
		talloc_free(cmd);
		goto fail;
	}

	/* Try the empty channel immediately. Install write interest only while
	 * there is an unsent suffix or another frame ahead of this one. */
	if (!instance->command_count) {
		list_head_init(&instance->commands);
		ev_io_init(&instance->command_writer, command_ready,
			   instance->sec_mod_fd, EV_WRITE);
		instance->command_writer.data = instance;
	}
	list_add_tail(&instance->commands, &cmd->node);
	instance->command_count++;
	if (instance->command_count == 1 && command_write(instance) < 0) {
		command_error(instance);
		return -1;
	}
	if (instance->command_count)
		ev_io_start(main_loop, &instance->command_writer);
	return 0;
fail:
	if (!open_id)
		command_error(instance);
	return -1;
}

static int receive_session_reply(sec_mod_instance_st *, const uint8_t *,
				 size_t);

/* Session replies retain the old large-configuration allowance. Other
 * commands use the normal IPC bound and unknown commands are rejected. */
static unsigned int sec_mod_reply_limit(uint8_t cmd)
{
	if (cmd <= MIN_SECM_CMD || cmd >= MAX_SECM_CMD)
		return 0;
	return cmd == CMD_SECM_SESSION_REPLY ? INT_MAX : MAX_MSG_SIZE;
}

int handle_sec_mod_commands(sec_mod_instance_st *sec_mod_instance)
{
	struct main_server_st *s = sec_mod_instance->server;
	uint8_t cmd, *raw;
	int ret, raw_len;
	void *pool;
	BanIpMsg *tmsg = NULL;
	ret = ipc_frame_recv(s, sec_mod_instance->sec_mod_fd,
			     &sec_mod_instance->reply_frame,
			     sec_mod_reply_limit);
	if (ret <= 0)
		return ret;
	pool = talloc_new(s);
	if (pool == NULL)
		return ERR_MEM;
	PROTOBUF_ALLOCATOR(pa, pool);
	cmd = sec_mod_instance->reply_frame.header[0];
	raw_len = sec_mod_instance->reply_frame.length;
	raw = talloc_steal(pool, sec_mod_instance->reply_frame.data);
	sec_mod_instance->reply_frame.data = NULL;
	sec_mod_instance->reply_frame.received = 0;
	sec_mod_instance->reply_frame.header_read = 0;
	mslog(s, NULL, LOG_DEBUG,
	      "main received message '%s' from sec-mod of %u bytes",
	      cmd_request_to_str(cmd), (unsigned int)raw_len);

	switch (cmd) {
	case CMD_SECM_SESSION_REPLY:
		ret = receive_session_reply(sec_mod_instance, raw, raw_len);
		goto cleanup;
	case CMD_SECM_BAN_IP: {
		BanIpReplyMsg reply = BAN_IP_REPLY_MSG__INIT;

		tmsg = ban_ip_msg__unpack(&pa, raw_len, raw);
		if (tmsg == NULL) {
			mslog(s, NULL, LOG_ERR, "error unpacking sec-mod data");
			ret = ERR_BAD_COMMAND;
			goto cleanup;
		}
		/* No need to authenticate tmsg->ip as sec-mod is trusted */
		ret = add_str_ip_to_ban_list(s, tmsg->ip, tmsg->score);
		if (ret < 0) {
			reply.reply = AUTH__REP__FAILED;
		} else {
			/* no need to send a reply at all */
			ret = 0;
			goto cleanup;
		}

		reply.sid.data = tmsg->sid.data;
		reply.sid.len = tmsg->sid.len;
		reply.has_sid = tmsg->has_sid;

		mslog(s, NULL, LOG_DEBUG, "sending msg %s to sec-mod",
		      cmd_request_to_str(CMD_SECM_BAN_IP_REPLY));

		ret = main_send_command(sec_mod_instance, 0,
					CMD_SECM_BAN_IP_REPLY, &reply.base);
		if (ret < 0) {
			mslog(s, NULL, LOG_ERR, "could not send reply cmd %d.",
			      (unsigned int)cmd);
			ret = ERR_BAD_COMMAND;
			goto cleanup;
		}

		safe_memset(tmsg->sid.data, 0, tmsg->sid.len);
		safe_memset(raw, 0, raw_len);
	}

	break;
	case CMD_SECM_STATS: {
		SecmStatsMsg *smsg = NULL;

		smsg = secm_stats_msg__unpack(&pa, raw_len, raw);
		if (smsg == NULL) {
			mslog(s, NULL, LOG_ERR, "error unpacking sec-mod data");
			ret = ERR_BAD_COMMAND;
			goto cleanup;
		}

		sec_mod_instance->secmod_client_entries =
			smsg->secmod_client_entries;
		sec_mod_instance->tlsdb_entries = smsg->secmod_tlsdb_entries;
		sec_mod_instance->max_auth_time = smsg->secmod_max_auth_time;
		sec_mod_instance->avg_auth_time = smsg->secmod_avg_auth_time;
		update_auth_failures(s, smsg->secmod_auth_failures);

	}

	break;
	default:
		mslog(s, NULL, LOG_ERR, "unknown CMD from sec-mod 0x%x.",
		      (unsigned int)cmd);
		ret = ERR_BAD_COMMAND;
		goto cleanup;
	}

	ret = 0;
cleanup:
	if (tmsg != NULL)
		ban_ip_msg__free_unpacked(tmsg, &pa);
	safe_memset(raw, 0, raw_len);
	talloc_free(pool);

	return ret;
}

static void append_routes(sec_mod_instance_st *sec_mod_instance, proc_st *proc,
			  GroupCfgSt *gc)
{
	vhost_cfg_st *vhost = proc->vhost;
	/* a user without routes of its own gets the vhost's; with
	 * append-routes, a user with routes gets them as well */
	unsigned int vhost_routes = vhost->config->append_routes ||
				    gc->routes == NULL;
	/* a session with no routes is a full tunnel, which already
	 * reaches the networks behind the other clients */
	unsigned int full_tunnel = gc->routes == NULL &&
				   vhost->config->network->n_routes == 0;
	unsigned int n_iroutes = full_tunnel ? 0 :
					       vhost->config->n_known_iroutes;

	/* if we have known_iroutes, we must append them to the routes list */
	if (n_iroutes > 0 || vhost->config->append_routes) {
		main_server_st *s = sec_mod_instance->server;
		char **old_routes = gc->routes;
		unsigned int old_routes_size = gc->n_routes;
		unsigned int i, j, append;
		unsigned int to_append = 0;

		to_append = n_iroutes;
		if (vhost_routes)
			to_append += vhost->config->network->n_routes;

		gc->routes =
			talloc_array(proc, char *, old_routes_size + to_append);
		if (gc->routes == NULL) {
			gc->routes = old_routes;
			mslog(s, proc, LOG_ERR, "memory error");
			return;
		}
		gc->n_routes = 0;

		for (i = 0; i < old_routes_size; i++) {
			gc->routes[i] = talloc_strdup(proc, old_routes[i]);
			if (gc->routes[i] == NULL)
				break;
			gc->n_routes++;
		}

		if (vhost_routes) {
			/* Append all global routes */
			for (i = 0; i < vhost->config->network->n_routes; i++) {
				gc->routes[gc->n_routes] = talloc_strdup(
					proc,
					vhost->config->network->routes[i]);
				if (gc->routes[gc->n_routes] == NULL)
					break;
				gc->n_routes++;
			}
		}

		/* Append any iroutes that are known and don't match the client's */
		for (i = 0; i < n_iroutes; i++) {
			append = 1;
			for (j = 0; j < gc->n_iroutes; j++) {
				if (strcmp(gc->iroutes[j],
					   vhost->config->known_iroutes[i]) ==
				    0) {
					append = 0;
					break;
				}
			}

			if (append) {
				gc->routes[gc->n_routes] = talloc_strdup(
					proc, vhost->config->known_iroutes[i]);
				if (gc->routes[gc->n_routes] == NULL)
					break;
				gc->n_routes++;
			}
		}

		if (vhost->config->append_routes) {
			/* Append no-routes */
			if (vhost->config->network->n_no_routes == 0)
				return;

			old_routes = gc->no_routes;
			old_routes_size = gc->n_no_routes;

			gc->no_routes = talloc_array(
				proc, char *,
				old_routes_size +
					vhost->config->network->n_no_routes);
			if (gc->no_routes == NULL) {
				gc->no_routes = old_routes;
				mslog(s, proc, LOG_ERR, "memory error");
				return;
			}
			gc->n_no_routes = 0;

			for (i = 0; i < old_routes_size; i++) {
				gc->no_routes[i] =
					talloc_strdup(proc, old_routes[i]);
				if (gc->no_routes[i] == NULL)
					break;
				gc->n_no_routes++;
			}

			for (i = 0; i < vhost->config->network->n_no_routes;
			     i++) {
				gc->no_routes[gc->n_no_routes] = talloc_strdup(
					proc,
					vhost->config->network->no_routes[i]);
				if (gc->no_routes[gc->n_no_routes] == NULL)
					break;
				gc->n_no_routes++;
			}
		}
	}
}

static void apply_default_config(sec_mod_instance_st *sec_mod_instance,
				 proc_st *proc, GroupCfgSt *gc)
{
	vhost_cfg_st *vhost = proc->vhost;

	if (!gc->has_no_udp) {
		gc->no_udp = vhost->config->no_udp;
		gc->has_no_udp = 1;
	}

	append_routes(sec_mod_instance, proc, gc);

	if (gc->routes == NULL) {
		gc->routes = vhost->config->network->routes;
		gc->n_routes = vhost->config->network->n_routes;
	}

	/* a session that requests the default route gets no routes, like a
	 * vhost that requests it; not earlier, as append_routes() gives a
	 * user without routes the vhost's */
	if (ip_routes_have_default(gc->routes, gc->n_routes))
		gc->n_routes = 0;

	if (gc->no_routes == NULL) {
		gc->no_routes = vhost->config->network->no_routes;
		gc->n_no_routes = vhost->config->network->n_no_routes;
	}

	if (gc->dns == NULL) {
		gc->dns = vhost->config->network->dns;
		gc->n_dns = vhost->config->network->n_dns;
	}

	if (gc->nbns == NULL) {
		gc->nbns = vhost->config->network->nbns;
		gc->n_nbns = vhost->config->network->n_nbns;
	}

	if (gc->split_dns == NULL) {
		gc->split_dns = vhost->config->split_dns;
		gc->n_split_dns = vhost->config->n_split_dns;
	}

	if (!gc->has_interim_update_secs) {
		gc->interim_update_secs = vhost->config->stats_report_time;
		gc->has_interim_update_secs = 1;
	}

	if (!gc->has_session_timeout_secs) {
		gc->session_timeout_secs = vhost->config->session_timeout;
		gc->has_session_timeout_secs = 1;
	}

	if (!gc->has_deny_roaming) {
		gc->deny_roaming = vhost->config->deny_roaming;
		gc->has_deny_roaming = 1;
	}

	if (!gc->ipv4_net) {
		gc->ipv4_net = vhost->config->network->ipv4_network;
	}

	if (!gc->ipv4_netmask) {
		gc->ipv4_netmask = vhost->config->network->ipv4_netmask;
	}

	if (!gc->ipv6_net) {
		gc->ipv6_net = vhost->config->network->ipv6_network;
	}

	if (!gc->has_ipv6_prefix) {
		gc->ipv6_prefix = vhost->config->network->ipv6_prefix;
		gc->has_ipv6_prefix = 1;
	}

	if (!gc->has_ipv6_subnet_prefix) {
		gc->ipv6_subnet_prefix =
			vhost->config->network->ipv6_subnet_prefix;
		gc->has_ipv6_subnet_prefix = 1;
	}

#ifdef ANYCONNECT_CLIENT_COMPAT
	if (!gc->xml_config_file) {
		gc->xml_config_file = vhost->config->xml_config_file;
	}
#endif

	if (!gc->has_client_bypass_protocol) {
		gc->client_bypass_protocol =
			vhost->config->client_bypass_protocol;
		gc->has_client_bypass_protocol = 1;
	}

	if (!gc->has_rx_per_sec) {
		gc->rx_per_sec = vhost->config->rx_per_sec;
		gc->has_rx_per_sec = 1;
	}

	if (!gc->has_tx_per_sec) {
		gc->tx_per_sec = vhost->config->tx_per_sec;
		gc->has_tx_per_sec = 1;
	}

	if (!gc->has_net_priority) {
		gc->net_priority = vhost->config->net_priority;
		gc->has_net_priority = 1;
	}

	if (!gc->has_keepalive) {
		gc->keepalive = vhost->config->keepalive;
		gc->has_keepalive = 1;
	}

	if (!gc->has_dpd) {
		gc->dpd = vhost->config->dpd;
		gc->has_dpd = 1;
	}

	if (!gc->has_mobile_dpd) {
		gc->mobile_dpd = vhost->config->mobile_dpd;
		gc->has_mobile_dpd = 1;
	}

	if (!gc->has_max_same_clients) {
		gc->max_same_clients = vhost->config->max_same_clients;
		gc->has_max_same_clients = 1;
	}

	if (!gc->has_tunnel_all_dns) {
		gc->tunnel_all_dns = vhost->config->tunnel_all_dns;
		gc->has_tunnel_all_dns = 1;
	}

	if (!gc->has_restrict_user_to_routes) {
		gc->restrict_user_to_routes =
			vhost->config->restrict_user_to_routes;
		gc->has_restrict_user_to_routes = 1;
	}

	if (!gc->has_mtu) {
		gc->mtu = vhost->config->network->mtu;
		gc->has_mtu = 1;
	}

	if (!gc->has_idle_timeout) {
		gc->idle_timeout = vhost->config->idle_timeout;
		gc->has_idle_timeout = 1;
	}

	if (!gc->has_mobile_idle_timeout) {
		gc->mobile_idle_timeout = vhost->config->mobile_idle_timeout;
		gc->has_mobile_idle_timeout = 1;
	}

	if (gc->n_fw_ports == 0 && vhost->config->n_fw_ports > 0) {
		gc->n_fw_ports = vhost->config->n_fw_ports;
		gc->fw_ports = vhost->config->fw_ports;
	}

	/* since we keep pointers on s->config, increase its usage count */
	proc->config_usage_count = vhost->usage_count;
	(*proc->config_usage_count)++;
}

static int apply_session_reply(sec_mod_instance_st *sec_mod_instance,
			       proc_st *proc, SecmSessionReplyMsg *msg)
{
	main_server_st *s = sec_mod_instance->server;
	char str_ip[MAX_IP_STR];
	if (msg->reply != AUTH__REP__OK) {
		mslog(s, proc, LOG_DEBUG, "session initiation was rejected");
		update_auth_failures(s, 1);
		return -1;
	}

	proc->session_start_time = (time_t)msg->session_start_time;

	if (msg->username == NULL) {
		mslog(s, proc, LOG_INFO,
		      "no username present in session reply");
		return -1;
	}
	strlcpy(proc->username, msg->username, sizeof(proc->username));

	if (msg->user_agent != NULL) {
		strlcpy(proc->user_agent, msg->user_agent,
			sizeof(proc->user_agent));
	}

	if (msg->device_type != NULL) {
		strlcpy(proc->device_type, msg->device_type,
			sizeof(proc->device_type));
	}

	if (msg->device_platform != NULL) {
		strlcpy(proc->device_platform, msg->device_platform,
			sizeof(proc->device_platform));
	}

	/* override the group name in order to load the correct configuration in
	 * case his group is specified in the certificate */
	if (msg->groupname)
		strlcpy(proc->groupname, msg->groupname,
			sizeof(proc->groupname));

	if (msg->config == NULL) {
		mslog(s, proc, LOG_INFO,
		      "received invalid configuration for '%s'; could not initiate session",
		      proc->username);
		return -1;
	}

	memcpy(proc->ipv4_seed, &msg->ipv4_seed, sizeof(proc->ipv4_seed));

	proc->config = msg->config;
	proc->vhost = find_vhost(s->vconfig, msg->vhost);

	if (proc->config) {
		apply_default_config(sec_mod_instance, proc, proc->config);

		/* check whether the cookie IP matches */
		if (proc->config->deny_roaming != 0) {
			if (msg->ip == NULL) {
				return -1;
			}

			if (human_addr2((struct sockaddr *)&proc->remote_addr,
					proc->remote_addr_len, str_ip,
					sizeof(str_ip), 0) == NULL)
				return -1;

			if (!cookie_roaming_allowed(proc->config->deny_roaming,
						    msg->ip, str_ip)) {
				mslog(s, proc, LOG_INFO,
				      "user '%s' is reusing cookie from different IP (prev: %s, current: %s); rejecting",
				      proc->username, msg->ip, str_ip);
				return -1;
			}
		}
	}

	return 0;
}

static int release_abandoned_session(sec_mod_instance_st *instance,
				     const SecmSessionReplyMsg *reply)
{
	SecmSessionCloseMsg close = SECM_SESSION_CLOSE_MSG__INIT;
	if (reply->reply != AUTH__REP__OK)
		return 0;
	if (reply->sid.len != SID_SIZE)
		return ERR_BAD_COMMAND;
	/* Balance the reference granted just before cancellation. The worker
	 * is gone, but its cookie can still be used for a roaming reconnect. */
	close.sid = reply->sid;
	close.has_no_reply = close.no_reply = 1;
	return main_send_command(instance, 0, CMD_SECM_SESSION_CLOSE,
				 &close.base);
}

static int receive_session_reply(sec_mod_instance_st *instance,
				 const uint8_t *raw, size_t size)
{
	main_server_st *s = instance->server;
	SecmSessionReplyMsg *reply;
	proc_st *proc = NULL, *candidate;
	void *pool = talloc_new(s);
	PROTOBUF_ALLOCATOR(pa, pool);
	int ret = ERR_BAD_COMMAND;
	if (pool == NULL)
		return ERR_MEM;
	reply = secm_session_reply_msg__unpack(&pa, size, raw);
	if (reply == NULL || !reply->has_request_id || !reply->request_id)
		goto cleanup;
	/* The typeof-less CCAN helper evaluates its iterator for the offset.
	 * Use a type-based offset before candidate has been assigned. */
	list_for_each_off(&s->proc_list.head, candidate,
			  offsetof(proc_st, list))
	{
		if (candidate->session_request_id == reply->request_id &&
		    &s->sec_mod_instances[candidate->sec_mod_instance_index] ==
			    instance) {
			proc = candidate;
			break;
		}
	}
	if (proc == NULL) {
		/* Cancellation can cross an already queued successful reply.
		 * Release its reference even though the worker no longer exists. */
		ret = release_abandoned_session(instance, reply);
		goto cleanup;
	}
	ev_timer_stop(main_loop, &proc->session_timer);
	proc->session_request_id = 0;
	if (reply->reply == AUTH__REP__OK) {
		if (reply->sid.len != SID_SIZE ||
		    memcmp(reply->sid.data, proc->sid, SID_SIZE))
			goto cleanup;
	}
	/* Parsed config strings must outlive this dispatch, until proc removal. */
	talloc_steal(proc, pool);
	ret = apply_session_reply(instance, proc, reply);
	if (ret == 0)
		ret = complete_auth_cookie_req(s, proc);
	/* sec-mod grants its reference before main checks roaming and session
	 * reuse. A worker rejected here never owns tunnel statistics: release
	 * just the reference, as for an open cancelled before the reply. */
	if (ret == 0)
		proc->active_sid = 1;
	else if (release_abandoned_session(instance, reply) < 0)
		return ERR_BAD_COMMAND;
	if (handle_cookie_auth_res(s, proc, AUTH_COOKIE_REQ, ret) < 0)
		remove_proc(s, proc, RPROC_KILL);
	return 0;
cleanup:
	talloc_free(pool);
	return ret;
}

void session_open_cancel(main_server_st *s, proc_st *proc)
{
	SecmSessionCloseMsg msg = SECM_SESSION_CLOSE_MSG__INIT;
	sec_mod_instance_st *instance =
		&s->sec_mod_instances[proc->sec_mod_instance_index];
	if (!proc->session_request_id)
		return;
	ev_timer_stop(main_loop, &proc->session_timer);
	msg.sid.data = proc->sid;
	msg.sid.len = sizeof(proc->sid);
	msg.has_cancel_request_id = 1;
	msg.cancel_request_id = proc->session_request_id;
	msg.has_no_reply = msg.no_reply = 1;
	proc->session_request_id = 0;
	/* If sec-mod has seen no bytes, forget the open locally. Otherwise the
	 * queued suffix must precede the cancellation, even after proc is freed. */
	if (instance->command_count) {
		struct main_command *cmd;
		list_for_each_off(&instance->commands, cmd,
				  offsetof(struct main_command, node))
		{
			if (cmd->open_id == msg.cancel_request_id &&
			    !cmd->offset) {
				command_free(instance, cmd);
				return;
			}
		}
	}
	if (main_send_command(instance, 0, CMD_SECM_SESSION_CLOSE, &msg.base) <
	    0)
		mslog(s, proc, LOG_ERR,
		      "could not cancel pending session open");
}

static void session_open_timeout(EV_P_ ev_timer *timer, int revents)
{
	proc_st *proc = timer->data;
	main_server_st *s = proc->session_server;
	session_open_cancel(s, proc);
	if (handle_cookie_auth_res(s, proc, AUTH_COOKIE_REQ,
				   ERR_AUTH_UNAVAILABLE) < 0)
		remove_proc(s, proc, RPROC_KILL);
}

int session_open(sec_mod_instance_st *sec_mod_instance, struct proc_st *proc,
		 const uint8_t *cookie, unsigned int cookie_size)
{
	int ret;
	main_server_st *s = sec_mod_instance->server;
	SecmSessionOpenMsg ireq = SECM_SESSION_OPEN_MSG__INIT;
	char str_ipv4[MAX_IP_STR];
	char str_ipv6[MAX_IP_STR];
	char remote_ip[MAX_IP_STR];

	if (cookie == NULL || cookie_size != SID_SIZE ||
	    proc->session_request_id != 0 ||
	    sec_mod_instance->session_request_sequence == UINT64_MAX)
		return -1;

	ireq.has_request_id = 1;
	ireq.request_id = ++sec_mod_instance->session_request_sequence;
	ireq.sid.data = (void *)cookie;
	ireq.sid.len = cookie_size;
	/* Copy main's canonical peer address into the queued command. Sec-mod
	 * must check roaming before displacing an admission still waiting on Start. */
	ireq.remote_ip = human_addr2((struct sockaddr *)&proc->remote_addr,
				     proc->remote_addr_len, remote_ip,
				     sizeof(remote_ip), 0);
	if (ireq.remote_ip == NULL)
		return -1;

	if (proc->ipv4 && human_addr2((struct sockaddr *)&proc->ipv4->rip,
				      proc->ipv4->rip_len, str_ipv4,
				      sizeof(str_ipv4), 0) != NULL) {
		ireq.ipv4 = str_ipv4;
	}

	if (proc->ipv6 && human_addr2((struct sockaddr *)&proc->ipv6->rip,
				      proc->ipv6->rip_len, str_ipv6,
				      sizeof(str_ipv6), 0) != NULL) {
		ireq.ipv6 = str_ipv6;
	}

	mslog(s, proc, LOG_DEBUG, "sending msg %s to sec-mod",
	      cmd_request_to_str(CMD_SECM_SESSION_OPEN));

	ret = main_send_command(sec_mod_instance, ireq.request_id,
				CMD_SECM_SESSION_OPEN, &ireq.base);
	if (ret < 0) {
		mslog(s, proc, LOG_ERR,
		      "error sending message to sec-mod cmd socket");
		return -1;
	}

	proc->session_request_id = ireq.request_id;
	proc->session_server = s;
	proc->status = PS_AUTH_INIT;
	ev_timer_init(&proc->session_timer, session_open_timeout,
		      MAIN_SEC_MOD_TIMEOUT, 0.);
	proc->session_timer.data = proc;
	ev_timer_start(main_loop, &proc->session_timer);
	return ERR_AUTH_PENDING;
}

static void reset_stats(main_server_st *s, time_t now)
{
	unsigned int i;
	unsigned long max_auth_time = 0;
	unsigned long avg_auth_time = 0;

	for (i = 0; i < s->sec_mod_instance_count; i++) {
		max_auth_time = MAX(max_auth_time,
				    s->sec_mod_instances[i].max_auth_time);
		s->sec_mod_instances[i].max_auth_time = 0;
		avg_auth_time += s->sec_mod_instances[i].avg_auth_time;
		s->sec_mod_instances[i].avg_auth_time = 0;
	}
	if (s->sec_mod_instance_count != 0)
		avg_auth_time /= s->sec_mod_instance_count;
	mslog(s, NULL, LOG_INFO, "Start statistics block");
	mslog(s, NULL, LOG_INFO, "Total sessions handled: %lu",
	      (unsigned long)s->stats.total_sessions_closed);
	mslog(s, NULL, LOG_INFO, "Sessions handled: %lu",
	      (unsigned long)s->stats.sessions_closed);
	mslog(s, NULL, LOG_INFO, "Maximum session time: %lu min",
	      (unsigned long)s->stats.max_session_mins);
	mslog(s, NULL, LOG_INFO, "Average session time: %lu min",
	      (unsigned long)s->stats.avg_session_mins);
	mslog(s, NULL, LOG_INFO, "Closed due to timeout sessions: %lu",
	      (unsigned long)s->stats.session_timeouts);
	mslog(s, NULL, LOG_INFO, "Closed due to timeout (idle) sessions: %lu",
	      (unsigned long)s->stats.session_idle_timeouts);
	mslog(s, NULL, LOG_INFO, "Closed due to error sessions: %lu",
	      (unsigned long)s->stats.session_errors);

	mslog(s, NULL, LOG_INFO, "Total authentication failures: %lu",
	      (unsigned long)s->stats.total_auth_failures);
	mslog(s, NULL, LOG_INFO, "Authentication failures: %lu",
	      (unsigned long)s->stats.auth_failures);
	mslog(s, NULL, LOG_INFO, "Maximum authentication time: %lu sec",
	      max_auth_time);
	mslog(s, NULL, LOG_INFO, "Average authentication time: %lu sec",
	      avg_auth_time);
	mslog(s, NULL, LOG_INFO, "Data in: %lu, out: %lu kbytes",
	      (unsigned long)s->stats.kbytes_in,
	      (unsigned long)s->stats.kbytes_out);
	mslog(s, NULL, LOG_INFO,
	      "End of statistics block; resetting non-total stats");

	s->stats.session_idle_timeouts = 0;
	s->stats.session_timeouts = 0;
	s->stats.session_errors = 0;
	s->stats.sessions_closed = 0;
	s->stats.auth_failures = 0;
	s->stats.last_reset = now;
	s->stats.kbytes_in = 0;
	s->stats.kbytes_out = 0;
	s->stats.max_session_mins = 0;
}

static void update_main_stats(main_server_st *s, struct proc_st *proc)
{
	uint64_t kb_in, kb_out;
	time_t now = time(NULL), stime;
	vhost_cfg_st *vhost = proc->vhost;

	if (vhost->static_config.stats_reset_time != 0 &&
	    now - s->stats.last_reset > vhost->static_config.stats_reset_time) {
		mslog(s, NULL, LOG_INFO, "resetting stats counters");
		reset_stats(s, now);
	}

	if (proc->discon_reason == REASON_IDLE_TIMEOUT)
		s->stats.session_idle_timeouts++;
	else if (proc->discon_reason == REASON_SESSION_TIMEOUT)
		s->stats.session_timeouts++;
	else if (proc->discon_reason == REASON_ERROR)
		s->stats.session_errors++;

	s->stats.sessions_closed++;
	s->stats.total_sessions_closed++;
	if (s->stats.sessions_closed == 0) { /* overflow */
		goto reset;
	}

	kb_in = proc->bytes_in / 1000;
	kb_out = proc->bytes_out / 1000;

	if (s->stats.kbytes_in + kb_in < s->stats.kbytes_in)
		goto reset;

	if (s->stats.kbytes_out + kb_out < s->stats.kbytes_out)
		goto reset;

	s->stats.kbytes_in += kb_in;
	s->stats.kbytes_out += kb_out;

	if (s->stats.min_mtu == 0 || proc->mtu < s->stats.min_mtu)
		s->stats.min_mtu = proc->mtu;
	if (s->stats.max_mtu == 0 || proc->mtu > s->stats.max_mtu)
		s->stats.max_mtu = proc->mtu;

	/* connection time in minutes */
	stime = (now - proc->conn_time) / 60;
	if (stime > 0) {
		s->stats.avg_session_mins = ((s->stats.sessions_closed - 1) *
						     s->stats.avg_session_mins +
					     stime) /
					    s->stats.sessions_closed;
		if (stime > s->stats.max_session_mins)
			s->stats.max_session_mins = stime;
	}

	return;
reset:
	mslog(s, NULL, LOG_INFO,
	      "overflow on updating server statistics, resetting stats");
	reset_stats(s, now);
}

int session_close(sec_mod_instance_st *sec_mod_instance, struct proc_st *proc)
{
	main_server_st *s = sec_mod_instance->server;
	int ret, e;
	SecmSessionCloseMsg ireq = SECM_SESSION_CLOSE_MSG__INIT;
	CliStatsMsg *msg = NULL;

	PROTOBUF_ALLOCATOR(pa, proc);

	ireq.bytes_in = proc->bytes_in;
	ireq.has_bytes_in = 1;
	ireq.bytes_out = proc->bytes_out;
	ireq.has_bytes_out = 1;
	ireq.sid.data = proc->sid;
	ireq.sid.len = sizeof(proc->sid);

	if (proc->invalidated)
		ireq.server_disconnected = 1;

	mslog(s, proc, LOG_DEBUG, "sending msg %s to sec-mod",
	      cmd_request_to_str(CMD_SECM_SESSION_CLOSE));

	ret = send_msg(proc, sec_mod_instance->sec_mod_fd_sync,
		       CMD_SECM_SESSION_CLOSE, &ireq,
		       (pack_size_func)secm_session_close_msg__get_packed_size,
		       (pack_func)secm_session_close_msg__pack);
	if (ret < 0) {
		mslog(s, proc, LOG_ERR,
		      "error sending message to sec-mod cmd socket");
		return -1;
	}

	ret = recv_msg(proc, sec_mod_instance->sec_mod_fd_sync,
		       CMD_SECM_CLI_STATS, (void *)&msg,
		       (unpack_func)cli_stats_msg__unpack,
		       MAIN_SEC_MOD_TIMEOUT);
	if (ret < 0) {
		e = errno;
		mslog(s, proc, LOG_ERR,
		      "error receiving auth cli stats message from sec-mod cmd socket: %s",
		      strerror(e));
		return ret;
	}

	proc->bytes_in = msg->bytes_in;
	proc->bytes_out = msg->bytes_out;
	if (msg->has_discon_reason) {
		proc->discon_reason = msg->discon_reason;
	}

	update_main_stats(s, proc);

	cli_stats_msg__free_unpacked(msg, &pa);

	return 0;
}

int secmod_reload(sec_mod_instance_st *sec_mod_instance)
{
	main_server_st *s = sec_mod_instance->server;
	int ret, e;

	mslog(s, NULL, LOG_DEBUG, "sending msg %s to sec-mod",
	      cmd_request_to_str(CMD_SECM_RELOAD));

	ret = send_msg(s->main_pool, sec_mod_instance->sec_mod_fd_sync,
		       CMD_SECM_RELOAD, NULL, NULL, NULL);
	if (ret < 0) {
		mslog(s, NULL, LOG_ERR,
		      "error sending message to sec-mod cmd socket");
		return -1;
	}

	ret = recv_msg(s->main_pool, sec_mod_instance->sec_mod_fd_sync,
		       CMD_SECM_RELOAD_REPLY, NULL, NULL, MAIN_SEC_MOD_TIMEOUT);
	if (ret < 0) {
		e = errno;
		mslog(s, NULL, LOG_ERR,
		      "error receiving reload reply message from sec-mod cmd socket: %s",
		      strerror(e));
		return ret;
	}

	return 0;
}

static void clear_unneeded_mem(struct list_head *vconfig)
{
	vhost_cfg_st *vhost = NULL;

	/* deinitialize certificate credentials etc. */
	list_for_each_rev(vconfig, vhost, list)
	{
		tls_vhost_deinit(vhost);
	}
}

/* Returns two file descriptors to be used for communication with sec-mod.
 * The sync_fd is used by main to send synchronous commands- commands which
 * expect a reply immediately.
 */
void run_sec_mod(sec_mod_instance_st *sec_mod_instance,
		 unsigned int sec_mod_instance_index)
{
	int e, fd[2], ret;
	int sfd[2];
	pid_t pid;
	const char *p;
	struct sockaddr_un addr;
	socklen_t addr_len;

	main_server_st *s = sec_mod_instance->server;

	/* fills sec_mod_instance->socket_file */

	if (sec_mod_instance_addr(secmod_socket_file_name(GETSCONFIG(s)),
				  sec_mod_instance_index, &addr,
				  &addr_len) < 0) {
		mslog(s, NULL, LOG_ERR,
		      "too long socket-file; cannot create socket: %s",
		      secmod_socket_file_name(GETSCONFIG(s)));
		exit(EXIT_FAILURE);
	}
	strlcpy(sec_mod_instance->socket_file, addr.sun_path,
		sizeof(sec_mod_instance->socket_file));
	mslog(s, NULL, LOG_DEBUG, "created sec-mod socket file (%s)",
	      sec_mod_instance->socket_file);

	if (GETSCONFIG(s)->chroot_dir != NULL) {
		ret = snprintf(sec_mod_instance->full_socket_file,
			       sizeof(sec_mod_instance->full_socket_file),
			       "%s/%s", GETSCONFIG(s)->chroot_dir,
			       sec_mod_instance->socket_file);
		if (ret != strlen(sec_mod_instance->full_socket_file)) {
			mslog(s, NULL, LOG_ERR,
			      "too long chroot path; cannot create socket: %s",
			      sec_mod_instance->full_socket_file);
			exit(EXIT_FAILURE);
		}
	} else {
		strlcpy(sec_mod_instance->full_socket_file,
			sec_mod_instance->socket_file,
			sizeof(sec_mod_instance->full_socket_file));
	}

	p = sec_mod_instance->full_socket_file;

	ret = socketpair(AF_UNIX, SOCK_STREAM, 0, fd);
	if (ret < 0) {
		mslog(s, NULL, LOG_ERR,
		      "error creating sec-mod command socket");
		exit(EXIT_FAILURE);
	}

	ret = socketpair(AF_UNIX, SOCK_STREAM, 0, sfd);
	if (ret < 0) {
		mslog(s, NULL, LOG_ERR,
		      "error creating sec-mod sync command socket");
		exit(EXIT_FAILURE);
	}

	pid = fork();
	if (pid == 0) { /* child */
		clear_lists(s);
		kill_on_parent_kill(SIGTERM);

#ifdef HAVE_MALLOC_TRIM
		/* try to return all the pages we've freed to
		 * the operating system. */
		malloc_trim(0);
#endif
		setproctitle(PACKAGE "-sm");
		close(fd[1]);
		close(sfd[1]);
		set_cloexec_flag(fd[0], 1);
		set_cloexec_flag(sfd[0], 1);
		/* the snapshot is main's, for the workers it starts */
		snapshot_terminate(config_snapshot);
		clear_unneeded_mem(s->vconfig);
		sec_mod_server(s->main_pool, s->config_pool, s->vconfig, p,
			       fd[0], sfd[0], sizeof(s->hmac_key), s->hmac_key,
			       s->sso_key, sec_mod_instance_index);
		exit(EXIT_SUCCESS);
	} else if (pid > 0) { /* parent */
		close(fd[0]);
		close(sfd[0]);
		sec_mod_instance->sec_mod_pid = pid;
		set_cloexec_flag(fd[1], 1);
		set_cloexec_flag(sfd[1], 1);
		sec_mod_instance->sec_mod_fd_sync = sfd[1];
		sec_mod_instance->sec_mod_fd = fd[1];
		return;
	} else {
		e = errno;
		mslog(s, NULL, LOG_ERR, "error in fork(): %s", strerror(e));
		exit(EXIT_FAILURE);
	}
}
