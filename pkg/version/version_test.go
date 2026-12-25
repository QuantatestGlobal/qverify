// Copyright (c) 2026 Quantatest Global Inc.
// SPDX-License-Identifier: Apache-2.0

package version

import "testing"

func TestVersionAndProduct(t *testing.T) {
	if Version == "" || Product == "" {
		t.Fatalf("version=%q product=%q", Version, Product)
	}
}
