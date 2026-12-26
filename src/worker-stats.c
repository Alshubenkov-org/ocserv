/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "config.h"
#include <inttypes.h>
#include <unistd.h>
#include "worker.h"
#include "html.h"
#include "tlslib.h"

static const char *periods[] = { "month", "today", "all" };
static const char *labels[] = { "This month", "Today", "All time" };

static bool parse_query(worker_st *ws, StatsPageRequest *req)
{
	char *query = strchr(ws->req.url, '?'), *field;
	bool period_seen = false, page_seen = false;
	req->page = 1;
	if (!query || !*++query)
		return true;
	while ((field = strsep(&query, "&")) != NULL) {
		if (!period_seen && strncmp(field, "period=", 7) == 0) {
			unsigned i;
			for (i = 0; i < ARRAY_SIZE(periods); i++)
				if (!strcmp(field + 7, periods[i]))
					break;
			if (i == ARRAY_SIZE(periods))
				return false;
			req->period = i;
			period_seen = true;
		} else if (!page_seen && strncmp(field, "page=", 5) == 0) {
			char *end;
			if (field[5] < '1' || field[5] > '9')
				return false;
			errno = 0;
			unsigned long page = strtoul(field + 5, &end, 10);
			if (errno || *end || page > UINT32_MAX)
				return false;
			req->page = page;
			page_seen = true;
		} else
			return false;
	}
	return true;
}

static const char *timestamp(int64_t epoch, char out[32])
{
	time_t when = epoch;
	struct tm utc;
	if (!epoch || !gmtime_r(&when, &utc) ||
	    !strftime(out, 32, "%Y-%m-%d %H:%M:%S", &utc))
		return "No successful update";
	return out;
}

static int render(str_st *body, const StatsPageRequest *req,
		  const StatsPageReply *rep)
{
	char date[32];
	if (str_append_str(
		    body,
		    "<!doctype html><html lang=en><head><meta charset=utf-8>"
		    "<meta name=viewport content='width=device-width, initial-scale=1'>"
		    "<meta http-equiv=refresh content=30><title>VPN traffic</title>"
		    "<style>body{font:1rem system-ui;margin:2rem;color:#17283b}"
		    "nav a{margin-right:1rem}table{border-collapse:collapse}"
		    "th,td{padding:.5rem .75rem;border-bottom:1px solid #bbb;text-align:right}"
		    "th:first-child,td:first-child,td:nth-child(2){text-align:left}"
		    "section{overflow-x:auto}</style></head><body><h1>VPN traffic</h1><nav>") <
	    0)
		return -1;
	for (unsigned i = 0; i < ARRAY_SIZE(periods); i++) {
		if (str_append_printf(body, "<a href='?period=%s'>%s</a>",
				      periods[i], labels[i]) < 0)
			return -1;
	}
	if (str_append_printf(
		    body,
		    "</nav><h2>%s</h2><p>Last successful update (UTC): %s</p>",
		    labels[req->period], timestamp(rep->last_update, date)) < 0)
		return -1;
	if (rep->storage_error &&
	    str_append_str(
		    body,
		    "<p role=alert>Accounting storage error. Reported usage may be incomplete.</p>") <
		    0)
		return -1;
	if (str_append_str(
		    body,
		    "<section><table><caption>Reported bytes by user</caption><thead><tr>"
		    "<th>Virtual host</th><th>Username</th><th>Active connections</th>"
		    "<th>Active upload</th><th>Active download</th><th>Period upload</th>"
		    "<th>Period download</th><th>Last update (UTC)</th></tr></thead><tbody>") <
	    0)
		return -1;
	for (size_t i = 0; i < rep->n_rows; i++) {
		StatsRow *row = rep->rows[i];
		const char *host = escape_html_text(body->pool, row->host);
		const char *user = escape_html_text(body->pool, row->username);
		if (!host || !user ||
		    str_append_printf(
			    body,
			    "<tr><td>%s</td><td>%s</td><td>%" PRIu64
			    "</td><td>%" PRIu64 "</td>"
			    "<td>%" PRIu64 "</td><td>%" PRIu64
			    "</td><td>%" PRIu64 "</td><td>%s</td></tr>",
			    host, user, row->active, row->active_upload,
			    row->active_download, row->upload, row->download,
			    timestamp(row->updated, date)) < 0)
			return -1;
	}
	if (str_append_str(body, "</tbody></table></section><p>") < 0)
		return -1;
	if (req->page > 1 &&
	    str_append_printf(body,
			      "<a href='?period=%s&amp;page=%u'>Previous</a> ",
			      periods[req->period], req->page - 1) < 0)
		return -1;
	if (rep->more && req->page < UINT32_MAX &&
	    str_append_printf(body, "<a href='?period=%s&amp;page=%u'>Next</a>",
			      periods[req->period], req->page + 1) < 0)
		return -1;
	return str_append_str(body, "</p></body></html>\n");
}

int response_stats_page(worker_st *ws, unsigned http_ver)
{
	StatsPageRequest req = STATS_PAGE_REQUEST__INIT;
	StatsPageReply *rep = NULL;
	int status = 401, sd, ret;
	const char *reason, *extra = "";
	str_st body;
	str_init(&body, ws);
	if (ws->req.authorization_received && ws->req.authorization_size > 0 &&
	    ws->req.authorization_size <= 1024) {
		req.remote_ip = ws->remote_ip_str;
		req.authorization.data = (uint8_t *)ws->req.authorization;
		req.authorization.len = ws->req.authorization_size;
		if (!parse_query(ws, &req))
			req.page = 0;
		status = 503;
		sd = connect_to_specific_secmod(ws, 0);
		if (sd >= 0) {
			ret = send_msg_to_secmod(
				ws, sd, CMD_SEC_STATS_PAGE, &req,
				(pack_size_func)
					stats_page_request__get_packed_size,
				(pack_func)stats_page_request__pack);
			if (ret >= 0 &&
			    recv_msg(ws, sd, CMD_SEC_STATS_PAGE_REPLY,
				     (void **)&rep,
				     (unpack_func)stats_page_reply__unpack,
				     WSRCONFIG(ws)->auth_timeout) >= 0)
				status = rep->status;
			close(sd);
		}
	}
	if (rep && (status == 200 || rep->storage_error) &&
	    render(&body, &req, rep) < 0) {
		status = 503;
		str_reset(&body);
	}
	switch (status) {
	case 404:
		return response_404(ws, http_ver);
	case 200:
		reason = "OK";
		break;
	case 400:
		reason = "Bad Request";
		break;
	case 401:
		reason = "Unauthorized";
		extra = "WWW-Authenticate: Basic realm=\"Traffic statistics\", charset=\"UTF-8\"\r\n";
		break;
	case 429:
		reason = "Too Many Requests";
		extra = "Retry-After: 30\r\n";
		break;
	default:
		status = 503;
		reason = "Service Unavailable";
		break;
	}
	if (cstp_printf(
		    ws,
		    "HTTP/1.%u %d %s\r\n%sCache-Control: no-store\r\n"
		    "Content-Type: text/html; charset=utf-8\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n",
		    http_ver, status, reason, extra, body.length) < 0)
		return -1;
	if (ws->parser->method != HTTP_HEAD && body.length)
		return cstp_send(ws, body.data, body.length);
	return 0;
}
