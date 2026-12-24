// Copyright (c) 2026 Quantatest Global Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package sourcecrypto

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"
)

const (
	maxFile = 1 << 20
	maxLine = 64 << 10
)

var errBinary = errors.New("sourcecrypto: binary")

var skipDirs = map[string]bool{
	".git": true, "node_modules": true, "vendor": true, "dist": true,
	".next": true, "__pycache__": true, "target": true, ".idea": true,
}

var sourceExts = map[string]string{
	".go": "go", ".py": "python", ".java": "java",
	".js": "javascript", ".jsx": "javascript", ".mjs": "javascript", ".cjs": "javascript",
	".ts": "typescript", ".tsx": "typescript",
	".c": "c", ".h": "c", ".cc": "cpp", ".cpp": "cpp", ".cxx": "cpp", ".hpp": "cpp", ".hh": "cpp",
	".cs": "csharp",
}

var manifestNames = map[string]bool{
	"go.mod": true, "package.json": true, "requirements.txt": true, "pom.xml": true,
}

// Scan walks root and returns findings from the files it actually reads.
func Scan(opt Options) (*Report, error) {
	if strings.TrimSpace(opt.Root) == "" {
		return nil, fmt.Errorf("sourcecrypto: path is required")
	}
	if opt.Now.IsZero() {
		opt.Now = time.Now().UTC()
	}
	resolved, err := filepath.EvalSymlinks(opt.Root)
	if err != nil {
		return nil, fmt.Errorf("sourcecrypto: path: %w", err)
	}
	info, err := os.Stat(resolved)
	if err != nil {
		return nil, fmt.Errorf("sourcecrypto: path: %w", err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("sourcecrypto: %s is not a directory", opt.Root)
	}
	rep := &Report{
		Schema:      reportSchema,
		Generator:   "qreadiness-sourcecrypto",
		Vendor:      "Quantatest Global",
		Target:      resolved,
		GeneratedAt: opt.Now.UTC().Format(time.RFC3339),
		Note:        reportNote,
		Findings:    []Finding{},
	}
	err = filepath.WalkDir(resolved, func(path string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			if d != nil && d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			if skipDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 || !d.Type().IsRegular() {
			return nil
		}
		lang, manifest := classifyFile(path)
		if lang == "" && !manifest {
			return nil
		}
		if fi, err := d.Info(); err != nil || fi.Size() > maxFile {
			return nil
		}
		rel, err := filepath.Rel(resolved, path)
		if err != nil {
			rel = path
		}
		findings, read, err := scanOne(rel, path, lang, manifest)
		if err != nil || !read {
			return nil
		}
		rep.FilesRead++
		rep.Findings = append(rep.Findings, findings...)
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(rep.Findings, func(i, j int) bool {
		a, b := rep.Findings[i], rep.Findings[j]
		if a.Path != b.Path {
			return a.Path < b.Path
		}
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		return a.Rule < b.Rule
	})
	rep.finalize()
	return rep, nil
}

func classifyFile(path string) (lang string, manifest bool) {
	base := filepath.Base(path)
	if manifestNames[base] {
		return "manifest", true
	}
	return sourceExts[strings.ToLower(filepath.Ext(path))], false
}

func scanOne(rel, path, lang string, manifest bool) ([]Finding, bool, error) {
	lst, err := os.Lstat(path)
	if err != nil {
		return nil, false, err
	}
	if lst.Mode()&os.ModeSymlink != 0 || !lst.Mode().IsRegular() || lst.Size() > maxFile {
		return nil, false, nil
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, false, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxFile+1))
	if err != nil {
		return nil, false, err
	}
	if len(raw) > maxFile || bytes.IndexByte(raw, 0) >= 0 || !utf8.Valid(raw) && looksBinary(raw) {
		return nil, false, nil
	}
	text := string(raw)
	if manifest {
		return scanManifest(rel, path, text), true, nil
	}
	return scanSource(rel, lang, text), true, nil
}

func looksBinary(raw []byte) bool {
	n := len(raw)
	if n > 512 {
		n = 512
	}
	ctrl := 0
	for i := 0; i < n; i++ {
		if raw[i] < 0x09 {
			ctrl++
		}
	}
	return ctrl > 0
}

func scanSource(rel, lang, text string) []Finding {
	hybrid := fileHasHybridMLKEM(text)
	var lines []string
	sc := bufio.NewScanner(strings.NewReader(text))
	sc.Buffer(make([]byte, 0, 64*1024), maxLine)
	for sc.Scan() {
		lines = append(lines, sc.Text())
	}
	var out []Finding
	inKey := false
	for i, line := range lines {
		lineNo := i + 1
		next := ""
		if i+1 < len(lines) {
			next = lines[i+1]
		}
		if kind, header := pemPrivateHeader(line); kind != "" {
			out = append(out, Finding{
				ID:             findingID(rel, lineNo, "private-key", kind),
				Path:           rel,
				Line:           lineNo,
				Language:       lang,
				Rule:           "hardcoded-private-key",
				Primitive:      kind,
				Snippet:        redactPEMLine(header),
				Severity:       SeverityCritical,
				Recommendation: fixKey,
				Redacted:       true,
			})
			inKey = !strings.Contains(line, "END ")
			continue
		}
		if inKey {
			if strings.Contains(line, "END ") && strings.Contains(line, "PRIVATE KEY") {
				inKey = false
				continue
			}
			if looksLikePEMBody(line) {
				continue
			}
			// A one-line header in source is not a PEM block. Keep scanning.
			inKey = false
		}
		out = append(out, matchLine(rel, lang, lineNo, line, next, hybrid)...)
	}
	return out
}

func findingID(parts ...any) string {
	var b strings.Builder
	for i, p := range parts {
		if i > 0 {
			b.WriteByte('\n')
		}
		fmt.Fprint(&b, p)
	}
	sum := sha256.Sum256([]byte(b.String()))
	return "SC-" + hex.EncodeToString(sum[:8])
}

func clipSnippet(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 160 {
		s = s[:160]
	}
	return s
}

func (r *Report) finalize() {
	r.Summary = Summary{Findings: len(r.Findings)}
	for _, f := range r.Findings {
		switch f.Severity {
		case SeverityCritical:
			r.Summary.Critical++
		case SeverityHigh:
			r.Summary.High++
		case SeverityMedium:
			r.Summary.Medium++
		}
	}
}
