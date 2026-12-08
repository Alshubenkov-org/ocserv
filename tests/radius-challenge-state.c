/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Test: RADIUS Access-Challenge State tracking (REQ-AUTH-AUTH-003)
 * - Positive: initial + 4 identical-prompt MFA rounds with advancing State
 *   increment pst.counter (1..5), avoiding spurious wrong-password ban points.
 * - Negative 1: 6th identical-prompt round with rotating State exceeds
 *   MAX_IDENTICAL_PROMPT_STATE_ADVANCES (4) and does not advance pst.counter.
 * - Negative 2: repeated Access-Challenge with identical Reply-Message and
 *   identical State keeps pst.counter unchanged.
 * - Negative 3: initial password retry (state == NULL) keeps pst.counter == 0.
 */

#include <config.h>
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <talloc.h>

#include "auth/radius.h"

int main(void)
{
	void *pool = talloc_new(NULL);
	struct radius_st *pctx;
	passwd_msg_st pst;
	char state_buf[32];
	unsigned int round;

	assert(pool != NULL);
	pctx = talloc_zero(pool, struct radius_st);
	assert(pctx != NULL);

	/* Negative 3: state == NULL (initial password retry) leaves counter 0 */
	strlcpy(pctx->pass_msg,
		"Please enter your password:", sizeof(pctx->pass_msg));
	memset(&pst, 0, sizeof(pst));
	assert(radius_auth_funcs.auth_msg(pctx, pool, &pst) == 0);
	assert(pst.counter == 0);

	/* Positive: initial + 4 identical-prompt MFA rounds with advancing State */
	strlcpy(pctx->pass_msg, "Please enter challenge password.",
		sizeof(pctx->pass_msg));
	for (round = 1; round <= 5; round++) {
		int n = snprintf(state_buf, sizeof(state_buf), "stage-%u",
				 round);

		assert(n > 0 && n < (int)sizeof(state_buf));
		pctx->state = state_buf;
		pctx->state_len = (unsigned int)n;
		memset(&pst, 0, sizeof(pst));
		assert(radius_auth_funcs.auth_msg(pctx, pool, &pst) == 0);
		assert(pst.counter == round);
		assert(pst.msg_str != NULL &&
		       strcmp(pst.msg_str, pctx->pass_msg) == 0);
	}

	/* Negative 1: 6th identical-prompt round with new State stops advancing */
	{
		int n = snprintf(state_buf, sizeof(state_buf), "stage-6");

		assert(n > 0 && n < (int)sizeof(state_buf));
		pctx->state = state_buf;
		pctx->state_len = (unsigned int)n;
		memset(&pst, 0, sizeof(pst));
		assert(radius_auth_funcs.auth_msg(pctx, pool, &pst) == 0);
		assert(pst.counter == 5);
	}

	/* Negative 2: identical Reply-Message and identical State does not advance */
	memset(&pst, 0, sizeof(pst));
	assert(radius_auth_funcs.auth_msg(pctx, pool, &pst) == 0);
	assert(pst.counter == 5);

	/* Positive: changing Reply-Message with same State advances and resets cap */
	strlcpy(pctx->pass_msg, "Enter final token:", sizeof(pctx->pass_msg));
	memset(&pst, 0, sizeof(pst));
	assert(radius_auth_funcs.auth_msg(pctx, pool, &pst) == 0);
	assert(pst.counter == 6);

	/* Positive: binary State differing only after an embedded NUL advances */
	{
		static char bin_state1[3] = { 0x01, 0x00, 0x02 };
		static char bin_state2[3] = { 0x01, 0x00, 0x03 };

		pctx->state = bin_state1;
		pctx->state_len = sizeof(bin_state1);
		memset(&pst, 0, sizeof(pst));
		assert(radius_auth_funcs.auth_msg(pctx, pool, &pst) == 0);
		assert(pst.counter == 7);

		pctx->state = bin_state2;
		pctx->state_len = sizeof(bin_state2);
		memset(&pst, 0, sizeof(pst));
		assert(radius_auth_funcs.auth_msg(pctx, pool, &pst) == 0);
		assert(pst.counter == 8);
	}

	talloc_free(pool);
	return 0;
}
