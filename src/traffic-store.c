/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "traffic-store.h"

/* The checkpoint and the trigger which advances its UTC bucket are part of
 * the same SQLite statement transaction, including on an autocommit handle. */
#define DAILY_INSERT                                                \
	"INSERT INTO daily(day,host,user,updated,upload,download) " \
	"VALUES(date(NEW.updated,'unixepoch'),NEW.host,NEW.user,NEW.updated,"
#define DAILY_ADD                                                                         \
	") ON CONFLICT(day,host,user) DO UPDATE SET upload=daily.upload+excluded.upload," \
	"download=daily.download+excluded.download, updated=max(daily.updated,excluded.updated);"

int traffic_store_init(sqlite3 *db, int64_t generation)
{
	static const char schema[] =
		"CREATE TABLE IF NOT EXISTS connections("
		"run INTEGER, id INTEGER, host TEXT NOT NULL, user TEXT NOT NULL,"
		"upload INTEGER NOT NULL, download INTEGER NOT NULL, updated INTEGER NOT NULL,"
		"active INTEGER NOT NULL, PRIMARY KEY(run,id)) STRICT, WITHOUT ROWID;"
		"CREATE INDEX IF NOT EXISTS active_connections ON connections(run) WHERE active=1;"
		"CREATE TABLE IF NOT EXISTS daily("
		"day TEXT, host TEXT, user TEXT, upload INTEGER NOT NULL,"
		"download INTEGER NOT NULL, updated INTEGER NOT NULL,"
		"PRIMARY KEY(day,host,user)) STRICT, WITHOUT ROWID;"
		"CREATE INDEX IF NOT EXISTS latest_report ON daily(updated);"
		"CREATE TRIGGER IF NOT EXISTS first_report AFTER INSERT ON connections BEGIN " DAILY_INSERT
		"NEW.upload,NEW.download" DAILY_ADD " END;"
		"CREATE TRIGGER IF NOT EXISTS next_report AFTER UPDATE OF upload ON connections BEGIN " DAILY_INSERT
		"NEW.upload-OLD.upload,NEW.download-OLD.download" DAILY_ADD
		" END;";
	sqlite3_stmt *stmt = NULL;
	int rc = sqlite3_exec(db, schema, NULL, NULL, NULL);
	if (rc != SQLITE_OK)
		return rc;
	rc = sqlite3_prepare_v2(
		db, "UPDATE connections SET active=0 WHERE active=1 AND run<>?",
		-1, &stmt, NULL);
	if (rc == SQLITE_OK)
		rc = sqlite3_bind_int64(stmt, 1, generation);
	if (rc == SQLITE_OK && sqlite3_step(stmt) != SQLITE_DONE)
		rc = sqlite3_errcode(db);
	sqlite3_finalize(stmt);
	return rc;
}

int traffic_store_report(sqlite3 *db, int64_t generation, int64_t id,
			 const char *host, const char *user, uint64_t upload,
			 uint64_t download, bool closed, time_t updated)
{
	static const char sql[] =
		"INSERT INTO connections(run,id,host,user,upload,download,updated,active) "
		"VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(run,id) DO UPDATE SET "
		"upload=max(upload,excluded.upload), download=max(download,excluded.download),"
		"updated=excluded.updated, active=excluded.active WHERE active=1 AND "
		"(excluded.active=0 OR (excluded.upload>=upload AND excluded.download>=download))";
	sqlite3_stmt *stmt = NULL;
	int rc;
	if (upload > INT64_MAX || download > INT64_MAX)
		return SQLITE_TOOBIG;
	rc = sqlite3_prepare_v2(db, sql, -1, &stmt, NULL);
	if (rc == SQLITE_OK)
		rc = sqlite3_bind_int64(stmt, 1, generation);
	if (rc == SQLITE_OK)
		rc = sqlite3_bind_int64(stmt, 2, id);
	if (rc == SQLITE_OK)
		rc = sqlite3_bind_text(stmt, 3, host, -1, SQLITE_STATIC);
	if (rc == SQLITE_OK)
		rc = sqlite3_bind_text(stmt, 4, user, -1, SQLITE_STATIC);
	if (rc == SQLITE_OK)
		rc = sqlite3_bind_int64(stmt, 5, upload);
	if (rc == SQLITE_OK)
		rc = sqlite3_bind_int64(stmt, 6, download);
	if (rc == SQLITE_OK)
		rc = sqlite3_bind_int64(stmt, 7, updated);
	if (rc == SQLITE_OK)
		rc = sqlite3_bind_int(stmt, 8, !closed);
	if (rc == SQLITE_OK && sqlite3_step(stmt) != SQLITE_DONE)
		rc = sqlite3_errcode(db);
	sqlite3_finalize(stmt);
	return rc;
}
