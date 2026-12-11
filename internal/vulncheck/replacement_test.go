// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package vulncheck

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/google/go-cmp/cmp"
	"golang.org/x/tools/go/packages"
	"golang.org/x/tools/go/packages/packagestest"
	"golang.org/x/vuln/internal"
	"golang.org/x/vuln/internal/buildinfo"
	"golang.org/x/vuln/internal/client"
	"golang.org/x/vuln/internal/govulncheck"
	"golang.org/x/vuln/internal/osv"
	"golang.org/x/vuln/internal/test"
)

func TestFilterVulnsReplacement(t *testing.T) {
	const original = "example.com/original"
	const replacement = "example.com/replacement"
	for _, version := range []string{"v1.1.0", "v1.2.0", ""} {
		t.Run(version, func(t *testing.T) {
			mod := &packages.Module{Path: original, Version: "v1.0.0", Replace: &packages.Module{Path: replacement, Version: version}}
			var affected []osv.Affected
			for _, path := range []string{original, replacement, "example.com/other"} {
				affected = append(affected, osv.Affected{
					Module: osv.Module{Path: path},
					Ranges: []osv.Range{{Type: osv.RangeTypeSemver, Events: []osv.RangeEvent{{Introduced: "1.0.0"}, {Fixed: "1.2.0"}}}},
				})
			}
			entry := &osv.Entry{ID: "replacement", Affected: affected}
			got := affectingVulnerabilities([]*ModVulns{{Module: mod, Vulns: []*osv.Entry{entry}}}, "", "")
			want := affectingVulns{{Module: mod}}
			if version == "v1.1.0" {
				want[0].Vulns = []*osv.Entry{{ID: entry.ID, Affected: affected[1:2]}}
			}
			if diff := cmp.Diff(want, got); diff != "" {
				t.Errorf("(-want,+got):\n%s", diff)
			}
		})
	}
}

func TestVulnsForSymbolReplacement(t *testing.T) {
	const original = "example.com/original"
	const replacement = "example.com/replacement/v2"
	for _, tc := range []struct {
		name        string
		replacement string
		pkg         string
		advisoryPkg string
		symbols     []string
		symbol      string
		allPackages bool
		want        int
	}{
		{name: "root", replacement: replacement, advisoryPkg: replacement, symbols: []string{"Called"}, symbol: "Called", want: 1},
		{name: "nested", replacement: replacement, pkg: "/nested/pkg", advisoryPkg: replacement + "/nested/pkg", symbols: []string{"Called"}, symbol: "Called", want: 1},
		{name: "method", replacement: replacement, advisoryPkg: replacement, symbols: []string{"Receiver.Called"}, symbol: "Receiver.Called", want: 1},
		{name: "other_symbol", replacement: replacement, advisoryPkg: replacement, symbols: []string{"Called"}, symbol: "Safe"},
		{name: "other_package", replacement: replacement, pkg: "/nested", advisoryPkg: replacement + "/other", symbols: []string{"Called"}, symbol: "Called"},
		{name: "all_symbols", replacement: replacement, advisoryPkg: replacement, symbol: "Called", want: 1},
		{name: "all_packages", replacement: replacement, allPackages: true, symbol: "Called", want: 1},
		{name: "same_path", replacement: original, advisoryPkg: original, symbols: []string{"Called"}, symbol: "Called", want: 1},
		{name: "no_replacement", advisoryPkg: original, symbols: []string{"Called"}, symbol: "Called", want: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mod := &packages.Module{Path: original, Version: "v1.0.0"}
			if tc.replacement != "" {
				mod.Replace = &packages.Module{Path: tc.replacement, Version: "v2.0.0"}
			}
			var pkgs []osv.Package
			if !tc.allPackages {
				pkgs = []osv.Package{{Path: tc.advisoryPkg, Symbols: tc.symbols}}
			}
			entry := &osv.Entry{ID: "replacement", Affected: []osv.Affected{{
				EcosystemSpecific: osv.EcosystemSpecific{Packages: pkgs},
			}}}
			aff := affectingVulns{{Module: mod, Vulns: []*osv.Entry{entry}}}
			for _, module := range []string{original, internal.UnknownModulePath} {
				t.Run(module, func(t *testing.T) {
					got := aff.ForSymbol(module, original+tc.pkg, tc.symbol)
					if len(got) != tc.want {
						t.Fatalf("got %d vulnerabilities, want %d", len(got), tc.want)
					}
					if len(got) != 0 && got[0] != entry {
						t.Fatal("returned a different vulnerability")
					}
				})
			}
		})
	}
}

// TestReplacementAnalysis exercises the same versioned module replacement in
// source analysis and in the module and symbol information used by binary scans.
func TestReplacementAnalysis(t *testing.T) {
	const original = "example.com/original"
	const replacement = "example.com/replacement"
	for _, suffix := range []string{"", "/nested/pkg"} {
		for _, version := range []string{"v1.1.0", "v1.2.0"} {
			t.Run(suffix+"/"+version, func(t *testing.T) {
				pkgPath := original + suffix
				advisoryPath := replacement + suffix
				var entries []*osv.Entry
				for _, advisory := range []struct{ id, pkg, symbol string }{
					{"called", advisoryPath, "Called"},
					{"uncalled", advisoryPath, "NotCalled"},
					{"other_package", replacement + "/other", "Called"},
				} {
					entries = append(entries, &osv.Entry{ID: advisory.id, Affected: []osv.Affected{{
						Module: osv.Module{Path: replacement},
						Ranges: []osv.Range{{Type: osv.RangeTypeSemver, Events: []osv.RangeEvent{
							{Introduced: "1.0.0"}, {Fixed: "1.2.0"},
						}}},
						EcosystemSpecific: osv.EcosystemSpecific{Packages: []osv.Package{{
							Path: advisory.pkg, Symbols: []string{advisory.symbol},
						}}},
					}}})
				}
				c, err := client.NewInMemoryClient(entries)
				if err != nil {
					t.Fatal(err)
				}
				cfg := &govulncheck.Config{ScanLevel: "symbol"}
				check := func(t *testing.T, result *Result, err error, source bool) {
					t.Helper()
					if err != nil {
						t.Fatal(err)
					}
					want := 1
					if version == "v1.2.0" {
						want = 0
					}
					if len(result.Vulns) != want {
						t.Fatalf("got %d vulnerabilities, want %d", len(result.Vulns), want)
					}
					for _, v := range result.Vulns {
						if v.OSV.ID != "called" || v.Symbol != "Called" || v.Package.PkgPath != pkgPath {
							t.Errorf("got %s: %s.%s; want called: %s.Called", v.OSV.ID, v.Package.PkgPath, v.Symbol, pkgPath)
						}
						if source && v.CallSink == nil {
							t.Error("source finding has no call sink")
						}
					}
				}

				t.Run("source", func(t *testing.T) {
					file := "dep.go"
					if suffix != "" {
						file = suffix[1:] + "/dep.go"
					}
					e := packagestest.Export(t, packagestest.Modules, []packagestest.Module{
						{Name: "example.com/entry", Files: map[string]interface{}{
							"main.go": fmt.Sprintf(`package main
import dep %q
func main() { dep.Called(); dep.Safe() }
`, pkgPath),
						}},
						{Name: replacement + "@" + version, Files: map[string]interface{}{
							file: `package dep
//go:noinline
func Called() {}
func NotCalled() {}
//go:noinline
func Safe() {}
`,
						}},
					})
					defer e.Cleanup()
					// The exporter provides an offline module proxy. Load the replacement
					// through a real go.mod directive, preserving the original import path.
					gomod := fmt.Sprintf("module example.com/entry\nrequire %s v1.0.0\nreplace %s => %s %s\n", original, original, replacement, version)
					if err := os.WriteFile(e.File("example.com/entry", "go.mod"), []byte(gomod), 0644); err != nil {
						t.Fatal(err)
					}
					graph := NewPackageGraph("go1.26.0")
					if err := graph.LoadPackagesAndMods(e.Config, nil, []string{"."}, true); err != nil {
						t.Fatal(err)
					}
					mod := graph.GetPackage(pkgPath).Module
					if mod.Path != original || mod.Replace == nil || mod.Replace.Path != replacement || mod.Replace.Version != version {
						t.Fatalf("replacement not loaded: %+v", mod)
					}
					t.Run("calls", func(t *testing.T) {
						result, err := source(context.Background(), test.NewMockHandler(), cfg, c, graph)
						check(t, result, err, true)
					})
					t.Run("compiled_binary", func(t *testing.T) {
						filename := filepath.Join(t.TempDir(), "fixture")
						cmd := exec.Command("go", "build", "-o", filename, ".")
						cmd.Dir, cmd.Env = e.Config.Dir, e.Config.Env
						if out, err := cmd.CombinedOutput(); err != nil {
							t.Fatalf("go build: %v\n%s", err, out)
						}
						mods, symbols, info, err := buildinfo.ExtractPackagesAndSymbols(filename)
						if err != nil {
							t.Fatal(err)
						}
						bin := &Bin{Path: info.Path, Modules: mods, PkgSymbols: symbols, GoVersion: info.GoVersion}
						for _, setting := range info.Settings {
							switch setting.Key {
							case "GOOS":
								bin.GOOS = setting.Value
							case "GOARCH":
								bin.GOARCH = setting.Value
							}
						}
						result, err := binary(context.Background(), test.NewMockHandler(), bin, cfg, c)
						check(t, result, err, false)
					})
				})

				t.Run("binary", func(t *testing.T) {
					bin := &Bin{
						Modules:    []*packages.Module{{Path: original, Version: "v1.0.0", Replace: &packages.Module{Path: replacement, Version: version}}},
						PkgSymbols: []buildinfo.Symbol{{Pkg: pkgPath, Name: "Called"}, {Pkg: pkgPath, Name: "Safe"}},
						GoVersion:  "go1.26.0", GOOS: "linux", GOARCH: "amd64",
					}
					result, err := binary(context.Background(), test.NewMockHandler(), bin, cfg, c)
					check(t, result, err, false)
				})
			})
		}
	}
}
