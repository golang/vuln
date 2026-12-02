// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package vulncheck

import (
	"testing"

	"golang.org/x/tools/go/packages"
	"golang.org/x/vuln/internal"
)

func TestFindModuleNested(t *testing.T) {
	for _, test := range []struct {
		pkg  string
		want string
	}{
		{"example.com/cloud", "example.com/cloud"},
		{"example.com/cloud/storage", "example.com/cloud"},
		{"example.com/cloud/auth", "example.com/cloud/auth"},
		{"example.com/cloud/auth/jwt", "example.com/cloud/auth"},
		{"example.com/cloud/auth/v2/jwt", "example.com/cloud/auth/v2"},
		{"example.com/cloud/authz", "example.com/cloud"},
		{"example.com/other", internal.UnknownModulePath},
	} {
		// The modules are kept in a map, so check several graphs
		// to cover different iteration orders.
		for range 20 {
			g := NewPackageGraph("go1.22.0")
			g.AddModules(
				&packages.Module{Path: "example.com/cloud", Version: "v1.9.0"},
				&packages.Module{Path: "example.com/cloud/auth", Version: "v0.2.0"},
				&packages.Module{Path: "example.com/cloud/auth/v2", Version: "v2.0.0"},
			)
			if got := g.findModule(test.pkg); got.Path != test.want {
				t.Fatalf("findModule(%q) = %q, want %q", test.pkg, got.Path, test.want)
			}
		}
	}
}
