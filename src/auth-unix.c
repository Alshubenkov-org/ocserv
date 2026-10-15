/*
 * Copyright (C) 2013 Nikos Mavrogiannopoulos
 *
 * This file is part of ocserv.
 *
 * ocserv is free software: you can redistribute it and/or modify it
 * under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 2 of the License, or
 * (at your option) any later version.
 *
 * ocserv is distributed in the hope that it will be useful, but
 * WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */

#include "config.h"
#include <stdio.h>
#include <string.h>
#include <sys/types.h>
#include <pwd.h>
#include <grp.h>
#include "sec-mod-auth.h"
#include "auth-unix.h"
#include "log.h"

#ifdef HAVE_GET_USER_AUTH_GROUP
/* Fills-in groupname, if the user is in a unix group, via getpwnam().
 * Returns -1 if the suggested group doesn't match one the groups, or
 * zero otherwise (an empty group is still success).
 */
int get_user_auth_group(const char *username, const char *suggested,
			char *groupname, int groupname_size)
{
	struct passwd *pwd;
	struct group *grp;
	int ret;
	unsigned int found;

	groupname[0] = 0;

	pwd = getpwnam(username);
	if (pwd != NULL) {
		if (suggested != NULL) {
			gid_t groups[MAX_GROUPS];
			int ngroups = ARRAY_SIZE(groups);
			unsigned int i;

			ret = getgrouplist(username, pwd->pw_gid, groups,
					   &ngroups);
			if (ret <= 0) {
				return 0;
			}

			found = 0;
			for (i = 0; i < ngroups; i++) {
				grp = getgrgid(groups[i]);
				if (grp != NULL &&
				    strcmp(suggested, grp->gr_name) == 0) {
					strlcpy(groupname, grp->gr_name,
						groupname_size);
					found = 1;
					break;
				}
			}

			if (found == 0) {
				oc_syslog(
					LOG_NOTICE,
					"user '%s' requested group '%s' but is not a member",
					username, suggested);
				return -1;
			}
		} else {
			struct group *grp = getgrgid(pwd->pw_gid);

			if (grp != NULL)
				strlcpy(groupname, grp->gr_name,
					groupname_size);
		}
	}

	return 0;
}

/* Fills 'groups' (up to MAX_GROUPS entries, allocated from 'pool') with the
 * names of all groups the user belongs to, including the primary and any
 * supplementary groups, and sets '*groups_size'. Groups whose GID cannot be
 * resolved to a name are skipped. Returns zero on success (an empty list is
 * still success, e.g. for an unknown user).
 */
int get_user_auth_groups(void *pool, const char *username, char **groups,
			 unsigned int *groups_size)
{
	struct passwd *pwd;
	struct group *grp;
	gid_t gids[MAX_GROUPS];
	int ngroups = ARRAY_SIZE(gids);
	unsigned int i;
	int ret;

	*groups_size = 0;

	pwd = getpwnam(username);
	if (pwd == NULL)
		return 0;

	ret = getgrouplist(username, pwd->pw_gid, gids, &ngroups);
	if (ret <= 0)
		return 0;

	for (i = 0; i < (unsigned int)ngroups && *groups_size < MAX_GROUPS;
	     i++) {
		grp = getgrgid(gids[i]);
		if (grp == NULL)
			continue;

		groups[*groups_size] = talloc_strdup(pool, grp->gr_name);
		if (groups[*groups_size] == NULL)
			break;
		(*groups_size)++;
	}

	return 0;
}

void unix_group_list(void *pool, unsigned int gid_min, char ***groupname,
		     unsigned int *groupname_size)
{
	struct group *grp;

	setgrent();

	*groupname_size = 0;
	*groupname = talloc_array(pool, char *, MAX_GROUPS);
	if (*groupname == NULL) {
		goto exit;
	}

	while ((grp = getgrent()) != NULL && (*groupname_size) < MAX_GROUPS) {
		if (grp->gr_gid >= gid_min) {
			(*groupname)[(*groupname_size)] =
				talloc_strdup(*groupname, grp->gr_name);
			if ((*groupname)[(*groupname_size)] == NULL)
				break;
			(*groupname_size)++;
		}
	}

exit:
	endgrent();
}

#endif
