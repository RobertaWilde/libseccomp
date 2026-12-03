#!/usr/bin/env python3

#
# Seccomp Library test program
#
# Copyright (c) 2026 Red Hat <pmoore@redhat.com>
# Author: Paul Moore <paul@paul-moore.com>
#

#
# This library is free software; you can redistribute it and/or modify it
# under the terms of version 2.1 of the GNU Lesser General Public License as
# published by the Free Software Foundation.
#

import argparse
import sys

import util

from seccomp import *

def test(args):
    f = SyscallFilter(KILL)
    g = SyscallFilter(KILL)
    f.add_rule(ALLOW, "read")
    f.add_rule(ALLOW, "write")
    g.add_rule(ALLOW, "read")
    g.add_rule(ALLOW, "close")
    f.merge_rules(g)
    f.add_rule_merge(ALLOW, "read")

    expected = SyscallFilter(KILL)
    expected.add_rule(ALLOW, "read")
    expected.add_rule(ALLOW, "write")
    expected.add_rule(ALLOW, "close")
    if not f.equivalent(expected):
        raise RuntimeError("merged filter is not equivalent")
    return f

args = util.get_opt()
ctx = test(args)
util.filter_output(args, ctx)

# kate: syntax python;
# kate: indent-mode python; space-indent on; indent-width 4; mixedindent off;
