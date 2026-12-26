/* SPDX-License-Identifier: GPL-2.0-or-later */
#include <stdio.h>
#include <stdlib.h>
#include <sqlite3.h>
#include "traffic-store.h"

#define CHECK(x)                                                             \
	do {                                                                 \
		if (!(x)) {                                                  \
			fprintf(stderr, "FAIL line %d: %s (%s)\n", __LINE__, \
				#x, sqlite3_errmsg(db));                     \
			exit(1);                                             \
		}                                                            \
	} while (0)
static sqlite3 *db;

static int scalar(const char *sql)
{
	sqlite3_stmt *stmt;
	CHECK(sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) == SQLITE_OK);
	CHECK(sqlite3_step(stmt) == SQLITE_ROW);
	int n = sqlite3_column_int(stmt, 0);
	sqlite3_finalize(stmt);
	return n;
}

int main(void)
{
	const long midnight = 1735689600;
	CHECK(sqlite3_open(":memory:", &db) == SQLITE_OK);
	CHECK(traffic_store_init(db, 1) == SQLITE_OK);
#define REPORT(id, up, down, end, t) \
	traffic_store_report(db, 1, id, "default", "<user>", up, down, end, t)
	CHECK(REPORT(1, 120, 80, 0, midnight - 1) == SQLITE_OK);
	CHECK(REPORT(1, 120, 80, 0, midnight - 1) == SQLITE_OK);
	CHECK(REPORT(1, 80, 40, 0, midnight) == SQLITE_OK);
	CHECK(REPORT(1, 160, 90, 0, midnight) == SQLITE_OK);
	CHECK(REPORT(2, 10, 4, 0, midnight) == SQLITE_OK);
	CHECK(scalar("SELECT COUNT(*) FROM connections") == 2);
	CHECK(scalar("SELECT upload FROM daily WHERE day='2024-12-31'") == 120);
	CHECK(scalar("SELECT download FROM daily WHERE day='2025-01-01'") ==
	      14);
	CHECK(sqlite3_exec(
		      db,
		      "CREATE TEMP TRIGGER fail BEFORE UPDATE ON daily BEGIN SELECT RAISE(ABORT,'disk failure'); END",
		      NULL, NULL, NULL) == SQLITE_OK);
	CHECK(REPORT(1, 200, 150, 0, midnight) != SQLITE_OK);
	CHECK(scalar("SELECT SUM(upload) FROM daily") == 170);
	CHECK(sqlite3_exec(db, "DROP TRIGGER fail", NULL, NULL, NULL) ==
	      SQLITE_OK);
	CHECK(REPORT(1, 200, 150, 1, midnight) == SQLITE_OK);
	CHECK(REPORT(1, 200, 150, 1, midnight) == SQLITE_OK);
	CHECK(REPORT(1, 160, 90, 0, midnight) == SQLITE_OK);
	CHECK(REPORT(3, 5, 6, 0, midnight) == SQLITE_OK);
	CHECK(scalar("SELECT SUM(upload) FROM daily") == 215);
	CHECK(scalar("SELECT SUM(download) FROM daily") == 160);
	CHECK(traffic_store_init(db, 2) == SQLITE_OK);
	CHECK(scalar("SELECT COUNT(*) FROM connections WHERE active=1") == 0);
	CHECK(scalar("SELECT COUNT(*) FROM connections") == 3);
	CHECK(scalar("SELECT SUM(upload) FROM daily") == 215);
	sqlite3_close(db);
	return 0;
}
