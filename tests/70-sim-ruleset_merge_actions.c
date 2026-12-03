/**
 * Seccomp Library test program
 *
 * Copyright (c) 2026 Red Hat <pmoore@redhat.com>
 * Author: Paul Moore <paul@paul-moore.com>
 */

/*
 * This library is free software; you can redistribute it and/or modify it
 * under the terms of version 2.1 of the GNU Lesser General Public License as
 * published by the Free Software Foundation.
 *
 * This library is distributed in the hope that it will be useful, but WITHOUT
 * ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or
 * FITNESS FOR A PARTICULAR PURPOSE.  See the GNU Lesser General Public License
 * for more details.
 *
 * You should have received a copy of the GNU Lesser General Public License
 * along with this library; if not, see <http://www.gnu.org/licenses>.
 */

#include <errno.h>
#include <unistd.h>

#include <seccomp.h>

#include "util.h"

int main(int argc, char *argv[])
{
	int rc;
	struct util_options opts;
	scmp_filter_ctx ctx_a = NULL, ctx_b = NULL, ctx_c = NULL;
	scmp_filter_ctx expected = NULL;

	rc = util_getopt(argc, argv, &opts);
	if (rc < 0)
		goto out;

	ctx_a = seccomp_init(SCMP_ACT_KILL);
	ctx_b = seccomp_init(SCMP_ACT_KILL);
	ctx_c = seccomp_init(SCMP_ACT_KILL);
	expected = seccomp_init(SCMP_ACT_KILL);
	if (ctx_a == NULL || ctx_b == NULL || ctx_c == NULL ||
	    expected == NULL) {
		rc = -ENOMEM;
		goto out;
	}

	rc = seccomp_rule_add(ctx_a, SCMP_ACT_ALLOW, SCMP_SYS(read), 1,
			      SCMP_A0(SCMP_CMP_EQ, 1));
	if (rc != 0)
		goto out;
	rc = seccomp_rule_add(ctx_b, SCMP_ACT_ERRNO(EPERM), SCMP_SYS(read), 1,
			      SCMP_A0(SCMP_CMP_EQ, 2));
	if (rc != 0)
		goto out;
	rc = seccomp_rule_add(ctx_c, SCMP_ACT_ALLOW, SCMP_SYS(close), 0);
	if (rc != 0)
		goto out;

	/* the actions differ but the argument filters are disjoint */
	rc = seccomp_ruleset_merge(ctx_a, ctx_b);
	if (rc != 0)
		goto out;
	ctx_b = NULL;
	rc = seccomp_ruleset_merge(ctx_a, ctx_c);
	if (rc != 0)
		goto out;
	ctx_c = NULL;

	rc = seccomp_rule_add(expected, SCMP_ACT_ALLOW, SCMP_SYS(read), 1,
			      SCMP_A0(SCMP_CMP_EQ, 1));
	if (rc != 0)
		goto out;
	rc = seccomp_rule_add(expected, SCMP_ACT_ERRNO(EPERM),
			      SCMP_SYS(read), 1, SCMP_A0(SCMP_CMP_EQ, 2));
	if (rc != 0)
		goto out;
	rc = seccomp_rule_add(expected, SCMP_ACT_ALLOW, SCMP_SYS(close), 0);
	if (rc != 0)
		goto out;

	rc = seccomp_ruleset_equivalent(ctx_a, expected);
	if (rc != 1) {
		rc = (rc < 0 ? rc : -EFAULT);
		goto out;
	}

	rc = util_filter_output(&opts, ctx_a);

out:
	seccomp_release(ctx_b);
	seccomp_release(ctx_c);
	seccomp_release(expected);
	seccomp_release(ctx_a);
	return (rc < 0 ? -rc : rc);
}
