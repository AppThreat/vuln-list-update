package anolis_test

import (
	"bytes"
	"compress/gzip"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/ulikunitz/xz"

	"github.com/appthreat/vuln-list-update/anolis"
)

const (
	index = `<a href="../">../</a> <a href="7.7/">7.7/</a> <a href="7.9/">7.9/</a>
<a href="7.10/">7.10/</a> <a href="8/">8/</a> <a href="8.10/">8.10/</a> <a href="epao/">epao/</a>`
	repomd = `<repomd><data type="primary"><location href="repodata/primary.xml.gz"/></data>
<data type="updateinfo"><location href="repodata/%s"/></data></repomd>`
	repomdNoAdvisories = `<repomd><data type="primary"><location href="repodata/primary.xml.gz"/></data></repomd>`
)

func xzData(t *testing.T, b []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	w, err := xz.NewWriter(&buf)
	require.NoError(t, err)
	_, err = w.Write(b)
	require.NoError(t, err)
	require.NoError(t, w.Close())
	return buf.Bytes()
}

func gzData(t *testing.T, b []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	_, err := w.Write(b)
	require.NoError(t, err)
	require.NoError(t, w.Close())
	return buf.Bytes()
}

func repomdFor(file string) []byte {
	return []byte(strings.Replace(repomd, "%s", file, 1))
}

func happyFiles(t *testing.T) map[string][]byte {
	t.Helper()
	anolis7, err := os.ReadFile("testdata/updateinfo_7.xml")
	require.NoError(t, err)
	anolis8, err := os.ReadFile("testdata/updateinfo_8.xml")
	require.NoError(t, err)
	return map[string][]byte{
		"/":                                      []byte(index),
		"/7.10/os/x86_64/os/repodata/repomd.xml": repomdFor("7-updateinfo.xml.gz"),
		"/7.10/os/x86_64/os/repodata/7-updateinfo.xml.gz":   gzData(t, anolis7),
		"/7.10/Plus/x86_64/os/repodata/repomd.xml":          repomdFor("8-updateinfo.xml.xz"),
		"/7.10/Plus/x86_64/os/repodata/8-updateinfo.xml.xz": xzData(t, anolis8),
		"/8/BaseOS/x86_64/os/repodata/repomd.xml":           repomdFor("8-updateinfo.xml.xz"),
		"/8/BaseOS/x86_64/os/repodata/8-updateinfo.xml.xz":  xzData(t, anolis8),
		"/8/AppStream/x86_64/os/repodata/repomd.xml":        []byte(repomdNoAdvisories),
	}
}

func serve(t *testing.T, files map[string][]byte, status map[string]int) *httptest.Server {
	t.Helper()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if code, ok := status[r.URL.Path]; ok {
			w.WriteHeader(code)
			return
		}
		b, ok := files[r.URL.Path]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = w.Write(b)
	}))
	t.Cleanup(ts.Close)
	return ts
}

func TestConfig_Update(t *testing.T) {
	ts := serve(t, happyFiles(t), nil)
	dir := filepath.Join(t.TempDir(), "anolis")
	stale := filepath.Join(dir, "8", "2020", "ANSA-2020:0001.json")
	require.NoError(t, os.MkdirAll(filepath.Dir(stale), 0o755))
	require.NoError(t, os.WriteFile(stale, []byte("{}"), 0o644))

	c := anolis.NewConfig(anolis.WithBaseURL(ts.URL), anolis.WithDir(dir), anolis.WithRetry(0))
	require.NoError(t, c.Update())

	var got []string
	require.NoError(t, filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, err := filepath.Rel(dir, path)
		got = append(got, filepath.ToSlash(rel))
		return err
	}))
	// Neither the bug fix notice, nor the Anolis 8 advisories served under
	// 7.10/Plus, nor the file of an earlier run.
	assert.Equal(t, []string{
		"7/2023/ANSA-2023:0002.json",
		"8/2021/ANSA-2021:0030.json",
		"8/2026/ANSA-2026:1169.json",
	}, got)

	for _, name := range got {
		want, err := os.ReadFile(filepath.Join("testdata", "golden", filepath.Base(name)))
		require.NoError(t, err)
		b, err := os.ReadFile(filepath.Join(dir, name))
		require.NoError(t, err)
		assert.JSONEq(t, string(want), string(b), name)
	}
}

func TestConfig_Update_Errors(t *testing.T) {
	tests := []struct {
		name    string
		files   func(map[string][]byte)
		status  map[string]int
		wantErr string
	}{
		{
			name:    "no releases",
			files:   func(f map[string][]byte) { f["/"] = []byte("<html></html>") },
			wantErr: "the list of releases is empty",
		},
		{
			name: "a release without advisories",
			files: func(f map[string][]byte) {
				f["/8/BaseOS/x86_64/os/repodata/repomd.xml"] = []byte(repomdNoAdvisories)
			},
			wantErr: "no security advisories found for Anolis OS 8",
		},
		{
			name:    "a server error is not a missing repository",
			files:   func(map[string][]byte) {},
			status:  map[string]int{"/8/Plus/x86_64/os/repodata/repomd.xml": http.StatusBadGateway},
			wantErr: "failed to fetch repomd.xml",
		},
		{
			name: "broken updateinfo",
			files: func(f map[string][]byte) {
				f["/8/BaseOS/x86_64/os/repodata/8-updateinfo.xml.xz"] = []byte("not xz")
			},
			wantErr: "failed to decompress updateinfo",
		},
		{
			name: "unknown compression",
			files: func(f map[string][]byte) {
				f["/8/BaseOS/x86_64/os/repodata/repomd.xml"] = repomdFor("8-updateinfo.xml.lz4")
				f["/8/BaseOS/x86_64/os/repodata/8-updateinfo.xml.lz4"] = []byte("x")
			},
			wantErr: "unsupported compression",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			files := happyFiles(t)
			tt.files(files)
			ts := serve(t, files, tt.status)
			dir := filepath.Join(t.TempDir(), "anolis")
			published := filepath.Join(dir, "8", "2021", "ANSA-2021:0030.json")
			require.NoError(t, os.MkdirAll(filepath.Dir(published), 0o755))
			require.NoError(t, os.WriteFile(published, []byte("{}"), 0o644))

			c := anolis.NewConfig(anolis.WithBaseURL(ts.URL), anolis.WithDir(dir), anolis.WithRetry(0))
			assert.ErrorContains(t, c.Update(), tt.wantErr)
			assert.FileExists(t, published, "a failed run must keep the published advisories")
		})
	}
}
