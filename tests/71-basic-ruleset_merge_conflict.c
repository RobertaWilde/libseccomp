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

#define CHECK(cond, rc) \
	do { \
		if (!(cond)) { \
			rc = -EFAULT; \
			goto out; \
		} \
	} while (0)

int main(void)
{
	int rc;
	scmp_filter_ctx dst = NULL, src = NULL, expected = NULL;
	scmp_filter_ctx dst2 = NULL, src2 = NULL, expected2 = NULL;

	dst = seccomp_init(SCMP_ACT_KILL);
	src = seccomp_init(SCMP_ACT_KILL);
	expected = seccomp_init(SCMP_ACT_KILL);
	if (dst == NULL || src == NULL || expected == NULL) {
		rc = -ENOMEM;
		goto out;
	}

	rc = seccomp_rule_add(dst, SCMP_ACT_ALLOW, SCMP_SYS(read), 1,
			      SCMP_A0(SCMP_CMP_EQ, 1));
	CHECK(rc == 0, rc);
	rc = seccomp_rule_add(src, SCMP_ACT_ERRNO(EPERM), SCMP_SYS(read), 1,
			      SCMP_A0(SCMP_CMP_EQ, 1));
	CHECK(rc == 0, rc);

	/* an overlapping rule with a different action is a conflict */
	rc = seccomp_ruleset_merge(dst, src);
	CHECK(rc == -EEXIST, rc);
	seccomp_release(src);
	src = NULL;

	rc = seccomp_rule_add(expected, SCMP_ACT_ALLOW, SCMP_SYS(read), 1,
			      SCMP_A0(SCMP_CMP_EQ, 1));
	CHECK(rc == 0, rc);

	/* the failed merge must not modify the destination */
	rc = seccomp_ruleset_equivalent(dst, expected);
	CHECK(rc == 1, rc);
	seccomp_release(dst);
	dst = NULL;
	seccomp_release(expected);
	expected = NULL;

	/* repeated rule insertion is accepted, conflicting insertion is not */
	dst = seccomp_init(SCMP_ACT_KILL);
	if (dst == NULL) {
		rc = -ENOMEM;
		goto out;
	}
	rc = seccomp_rule_add_merge(dst, SCMP_ACT_ALLOW, SCMP_SYS(read), 0);
	CHECK(rc == 0, rc);
	rc = seccomp_rule_add_merge(dst, SCMP_ACT_ALLOW, SCMP_SYS(read), 0);
	CHECK(rc == 0, rc);
	rc = seccomp_rule_add_merge(dst, SCMP_ACT_ERRNO(EPERM),
				    SCMP_SYS(read), 0);
	CHECK(rc == -EEXIST, rc);

	/* an unconditional rule overlaps every argument-specific rule */
	dst2 = seccomp_init(SCMP_ACT_KILL);
	src2 = seccomp_init(SCMP_ACT_KILL);
	expected2 = seccomp_init(SCMP_ACT_KILL);
	if (dst2 == NULL || src2 == NULL || expected2 == NULL) {
		rc = -ENOMEM;
		goto out;
	}
	rc = seccomp_rule_add(dst2, SCMP_ACT_ALLOW, SCMP_SYS(read), 0);
	CHECK(rc == 0, rc);
	rc = seccomp_rule_add(src2, SCMP_ACT_ERRNO(EPERM),
			      SCMP_SYS(read), 1, SCMP_A0(SCMP_CMP_EQ, 5));
	CHECK(rc == 0, rc);
	rc = seccomp_ruleset_merge(dst2, src2);
	CHECK(rc == -EEXIST, rc);
	seccomp_release(src2);
	src2 = NULL;

	rc = seccomp_rule_add(expected2, SCMP_ACT_ALLOW, SCMP_SYS(read), 0);
	CHECK(rc == 0, rc);
	rc = seccomp_ruleset_equivalent(dst2, expected2);
	CHECK(rc == 1, rc);
	seccomp_release(dst2);
	dst2 = NULL;
	seccomp_release(expected2);
	expected2 = NULL;

	/* conflicts already present in the source rule set are also rejected */
	dst2 = seccomp_init(SCMP_ACT_KILL);
	src2 = seccomp_init(SCMP_ACT_KILL);
	if (dst2 == NULL || src2 == NULL) {
		rc = -ENOMEM;
		goto out;
	}
	rc = seccomp_rule_add(src2, SCMP_ACT_ALLOW, SCMP_SYS(read), 1,
			      SCMP_A0(SCMP_CMP_EQ, 7));
	CHECK(rc == 0, rc);
	rc = seccomp_rule_add(src2, SCMP_ACT_ERRNO(EPERM), SCMP_SYS(read), 1,
			      SCMP_A0(SCMP_CMP_LE, 7));
	CHECK(rc == 0, rc);
	rc = seccomp_ruleset_merge(dst2, src2);
	CHECK(rc == -EEXIST, rc);

	rc = 0;

out:
	seccomp_release(dst);
	seccomp_release(src);
	seccomp_release(expected);
	seccomp_release(dst2);
	seccomp_release(src2);
	seccomp_release(expected2);
	return (rc < 0 ? -rc : rc);
}
