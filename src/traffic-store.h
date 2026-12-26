/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef TRAFFIC_STORE_H
#define TRAFFIC_STORE_H
#include <sqlite3.h>
#include <stdint.h>
#include <stdbool.h>
#include <time.h>

int traffic_store_init(sqlite3 *db, int64_t generation);
int traffic_store_report(sqlite3 *db, int64_t generation, int64_t id,
			 const char *host, const char *user, uint64_t upload,
			 uint64_t download, bool closed, time_t updated);
#endif
