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
    h = SyscallFilter(KILL)
    f.add_rule(ALLOW, "read", Arg(0, EQ, 1))
    g.add_rule(ERRNO(1), "read", Arg(0, EQ, 2))
    h.add_rule(ALLOW, "close")
    f.merge_rules(g)
    f.merge_rules(h)

    expected = SyscallFilter(KILL)
    expected.add_rule(ALLOW, "read", Arg(0, EQ, 1))
    expected.add_rule(ERRNO(1), "read", Arg(0, EQ, 2))
    expected.add_rule(ALLOW, "close")
    if not f.equivalent(expected):
        raise RuntimeError("merged filter is not equivalent")
    return f

args = util.get_opt()
ctx = test(args)
util.filter_output(args, ctx)

# kate: syntax python;
# kate: indent-mode python; space-indent on; indent-width 4; mixedindent off;
