// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package scan

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestParseFlagsDir(t *testing.T) {
	// The file arguments are relative to the directory of the -C flag.
	dir := t.TempDir()
	inDir := filepath.Join(dir, "indir")
	if err := os.WriteFile(inDir, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	t.Chdir(t.TempDir())
	if err := os.WriteFile("incwd", nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir("sub", 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join("sub", "insub"), nil, 0o644); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		args    []string
		wantErr string
	}{
		{[]string{"-C", dir, "-mode=binary", "indir"}, ""},
		{[]string{"-C", dir, "-mode=binary", "incwd"}, `"incwd" is not a file`},
		{[]string{"-C", "nosuchdir", "-mode=binary", inDir}, ""},
		{[]string{"-C", "sub", "-mode=binary", "insub"}, ""},
		{[]string{"-C", "sub", "-mode=binary", "incwd"}, `"incwd" is not a file`},
		{[]string{"-mode=binary", "incwd"}, ""},
		{[]string{"-C", dir, "-mode=extract", "indir"}, ""},
		{[]string{"-C", dir, "-mode=extract", "incwd"}, `"incwd" is not a file`},
		{[]string{"-C", dir, "indir"}, `"indir" is a file`},
		{[]string{"-C", dir, "incwd"}, ""},
	} {
		var stderr bytes.Buffer
		err := parseFlags(&config{}, &stderr, tc.args)
		if tc.wantErr == "" {
			if err != nil {
				t.Errorf("parseFlags(%q) = %v (%s); want no error", tc.args, err, strings.TrimSpace(stderr.String()))
			}
			continue
		}
		if err == nil || !strings.Contains(stderr.String(), tc.wantErr) {
			t.Errorf("parseFlags(%q) = %v (%s); want error %q", tc.args, err, strings.TrimSpace(stderr.String()), tc.wantErr)
		}
	}
}

func TestInDir(t *testing.T) {
	type test struct {
		dir, file, want string
	}
	tests := []test{
		{"", "app", "app"},
		{"dir", "app", filepath.Join("dir", "app")},
		{"dir", "./app", filepath.Join("dir", "app")},
		{"a/b", "../app", filepath.Join("a", "app")},
	}
	if runtime.GOOS == "windows" {
		tests = append(tests,
			test{`D:\dir`, `C:\bin\app`, `C:\bin\app`},
			test{`D:\dir`, `\bin\app`, `\bin\app`},
			test{`D:\dir`, `/bin/app`, `/bin/app`},
			test{`D:\dir`, `C:app`, `C:app`},
			test{`D:\dir`, `\\host\share\app`, `\\host\share\app`},
		)
	} else {
		tests = append(tests, test{"dir", "/bin/app", "/bin/app"})
	}
	for _, tc := range tests {
		cfg := &config{dir: tc.dir}
		if got := cfg.inDir(tc.file); got != tc.want {
			t.Errorf("inDir(%q) with -C %q = %q; want %q", tc.file, tc.dir, got, tc.want)
		}
	}
}
