// SPDX-FileCopyrightText: Copyright 2026 Dash0 Inc.
// SPDX-License-Identifier: GPL-3.0-only

//go:build ruleguard

package gorules

import "github.com/quasilyte/go-ruleguard/dsl"

func rawFlag(m dsl.Matcher) {
	m.Match(`if $x.RawFlag { $*_ }`).Report("Call IsAllowed instead of reading the flag")
}
