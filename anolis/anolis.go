// Package anolis fetches the Anolis OS Security Advisories (ANSA) from the
// updateinfo metadata of the Anolis OS package repositories.
package anolis

import (
	"bytes"
	"compress/gzip"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/ulikunitz/xz"
	"golang.org/x/xerrors"

	"github.com/appthreat/vuln-list-update/utils"
)

const (
	retry     = 3
	baseURL   = "https://mirrors.openanolis.cn/anolis"
	anolisDir = "anolis"
	// The file is the same for every architecture and lists the packages of
	// all of them.
	arch = "x86_64"
	// maxUpdateInfoSize bounds the decompressed size of one updateinfo file.
	// The largest one is about 100 MB.
	maxUpdateInfoSize = 1 << 30
)

var (
	// defaultRepos are the repositories that can carry an updateinfo file. The
	// file of BaseOS also covers AppStream, PowerTools and HighAvailability.
	defaultRepos = []string{
		"BaseOS", "AppStream", "PowerTools", "HighAvailability", "Extras",
		"Plus", "kernel-5.10", "kernel-6", "os", "updates", "extras",
	}

	releaseRegex = regexp.MustCompile(`href="(\d+)(?:\.(\d+))?/"`)
	idRegex      = regexp.MustCompile(`^ANSA-(\d{4}):\d+$`)
	cveRegex     = regexp.MustCompile(`^CVE-\d{4}-\d{4,}$`)

	errNoUpdateInfo = errors.New("no updateinfo")
)

type options struct {
	baseURL string
	dir     string
	retry   int
	repos   []string
}

type option func(*options)

// WithBaseURL replaces the address of the package repositories.
func WithBaseURL(url string) option {
	return func(opts *options) { opts.baseURL = url }
}

// WithDir replaces the directory that the advisories are written to.
func WithDir(dir string) option {
	return func(opts *options) { opts.dir = dir }
}

// WithRetry replaces the number of retries of a failed download.
func WithRetry(retry int) option {
	return func(opts *options) { opts.retry = retry }
}

// Config fetches the Anolis OS advisories.
type Config struct {
	*options
}

// NewConfig returns a Config for the public Anolis OS repositories.
func NewConfig(opts ...option) Config {
	o := &options{
		baseURL: baseURL,
		dir:     filepath.Join(utils.VulnListDir(), anolisDir),
		retry:   retry,
		repos:   defaultRepos,
	}
	for _, opt := range opts {
		opt(o)
	}
	return Config{options: o}
}

// Update downloads the advisories of every major release and replaces the
// published tree. Nothing is replaced when a download fails.
func (c Config) Update() error {
	releases, err := c.releases()
	if err != nil {
		return xerrors.Errorf("failed to list the Anolis OS releases: %w", err)
	}

	advisories := map[string]*Advisory{}
	for _, r := range releases {
		found := 0
		for _, repo := range c.repos {
			log.Printf("Fetching Anolis OS %s %s advisories", r.path, repo)
			info, err := c.fetchUpdateInfo(r.path, repo)
			if errors.Is(err, errNoUpdateInfo) {
				continue
			} else if err != nil {
				return xerrors.Errorf("failed to fetch the advisories of Anolis OS %s %s: %w", r.path, repo, err)
			}
			found += collect(advisories, r.major, info)
		}
		// An advisory file that moved must not look like a release without
		// advisories.
		if found == 0 {
			return xerrors.Errorf("no security advisories found for Anolis OS %s", r.path)
		}
	}

	if err := os.RemoveAll(c.dir); err != nil {
		return xerrors.Errorf("failed to remove the Anolis OS directory: %w", err)
	}
	for key, advisory := range advisories {
		if err := utils.Write(filepath.Join(c.dir, key+".json"), advisory); err != nil {
			return xerrors.Errorf("failed to write an Anolis OS advisory: %w", err)
		}
	}
	return nil
}

type release struct {
	major int
	path  string
}

// releases returns the directory to read for each major release. "8" and "23"
// point to the newest minor release, and its advisory file also holds the
// advisories of the earlier ones. A major release without such a directory (7)
// is read from its newest minor release.
func (c Config) releases() ([]release, error) {
	b, err := utils.FetchURL(c.baseURL+"/", "", c.retry)
	if err != nil {
		return nil, err
	}
	newest := map[int]int{}
	for _, m := range releaseRegex.FindAllStringSubmatch(string(b), -1) {
		major, err := strconv.Atoi(m[1])
		if err != nil {
			return nil, xerrors.Errorf("invalid release %q: %w", m[0], err)
		}
		minor := -1 // the directory of the major release itself
		if m[2] != "" {
			if minor, err = strconv.Atoi(m[2]); err != nil {
				return nil, xerrors.Errorf("invalid release %q: %w", m[0], err)
			}
		}
		if seen, ok := newest[major]; !ok || minor == -1 || (seen != -1 && minor > seen) {
			newest[major] = minor
		}
	}
	if len(newest) == 0 {
		return nil, xerrors.New("the list of releases is empty")
	}
	var releases []release
	for major, minor := range newest {
		path := strconv.Itoa(major)
		if minor != -1 {
			path = fmt.Sprintf("%d.%d", major, minor)
		}
		releases = append(releases, release{major: major, path: path})
	}
	slices.SortFunc(releases, func(a, b release) int { return a.major - b.major })
	return releases, nil
}

// fetchUpdateInfo returns errNoUpdateInfo for a repository that does not exist
// or that publishes no advisories.
func (c Config) fetchUpdateInfo(releasePath, repo string) (*updateInfo, error) {
	root := fmt.Sprintf("%s/%s/%s/%s/os/", c.baseURL, releasePath, repo, arch)
	b, err := utils.FetchURL(root+"repodata/repomd.xml", "", c.retry)
	if err != nil {
		var statusErr *utils.HTTPStatusError
		if errors.As(err, &statusErr) && statusErr.StatusCode == http.StatusNotFound {
			return nil, errNoUpdateInfo
		}
		return nil, xerrors.Errorf("failed to fetch repomd.xml: %w", err)
	}
	var md repoMd
	if err := xml.Unmarshal(b, &md); err != nil {
		return nil, xerrors.Errorf("failed to decode repomd.xml: %w", err)
	}
	href := ""
	for _, d := range md.Data {
		if d.Type == "updateinfo" {
			href = d.Location.Href
		}
	}
	if href == "" {
		return nil, errNoUpdateInfo
	}

	b, err = utils.FetchURL(root+href, "", c.retry)
	if err != nil {
		return nil, xerrors.Errorf("failed to fetch updateinfo: %w", err)
	}
	r, err := decompress(href, b)
	if err != nil {
		return nil, xerrors.Errorf("failed to decompress updateinfo: %w", err)
	}
	var info updateInfo
	if err := xml.NewDecoder(io.LimitReader(r, maxUpdateInfoSize)).Decode(&info); err != nil {
		return nil, xerrors.Errorf("failed to decode updateinfo: %w", err)
	}
	return &info, nil
}

func decompress(name string, b []byte) (io.Reader, error) {
	switch filepath.Ext(name) {
	case ".xz":
		return xz.NewReader(bytes.NewReader(b))
	case ".gz":
		return gzip.NewReader(bytes.NewReader(b))
	case ".xml":
		return bytes.NewReader(b), nil
	}
	return nil, xerrors.Errorf("unsupported compression: %s", name)
}

// collect adds the security advisories of one file to advisories, under the key
// "<major>/<year>/<id>", and returns how many it read.
//
// The file marks a few bug fix (ANBA) and enhancement (ANEA) notices as
// security updates. They name no CVE and are left out. So are the advisories of
// another major release: 7.9/Plus serves a copy of the file of 8/Plus.
func collect(advisories map[string]*Advisory, major int, info *updateInfo) int {
	product := fmt.Sprintf("Anolis %d", major)
	count := 0
	for _, u := range info.Updates {
		m := idRegex.FindStringSubmatch(u.ID)
		if u.Type != "security" || m == nil {
			continue
		}
		var cves []CVE
		for _, ref := range u.References {
			if ref.Type != "cve" {
				continue
			}
			if !cveRegex.MatchString(ref.ID) {
				log.Printf("%s: skip the malformed CVE id %q", u.ID, ref.ID)
				continue
			}
			cves = append(cves, CVE{ID: ref.ID, CVSS3: ref.CVSS3})
		}
		var packages []Package
		for _, col := range u.Collections {
			if col.Name != product {
				continue
			}
			for _, p := range col.Packages {
				packages = append(packages, Package{
					Name: p.Name, Epoch: p.Epoch, Version: p.Version, Release: p.Release,
				})
			}
		}
		if len(cves) == 0 || len(packages) == 0 {
			continue
		}
		count++

		// An advisory can be listed several times in one file and in the
		// files of several repositories, so its entries are merged.
		key := fmt.Sprintf("%d/%s/%s", major, m[1], u.ID)
		a, ok := advisories[key]
		if !ok {
			a = &Advisory{
				ID:          u.ID,
				Title:       u.Title,
				Product:     product,
				Issued:      u.Issued.Date,
				Updated:     u.Updated.Date,
				Severity:    u.Severity,
				Description: u.Description,
			}
			advisories[key] = a
		}
		a.CVEs = append(a.CVEs, cves...)
		slices.SortStableFunc(a.CVEs, func(x, y CVE) int { return strings.Compare(x.ID, y.ID) })
		a.CVEs = slices.CompactFunc(a.CVEs, func(x, y CVE) bool { return x.ID == y.ID })
		a.Packages = append(a.Packages, packages...)
		slices.SortFunc(a.Packages, func(x, y Package) int {
			return slices.Compare(
				[]string{x.Name, x.Epoch, x.Version, x.Release},
				[]string{y.Name, y.Epoch, y.Version, y.Release},
			)
		})
		a.Packages = slices.Compact(a.Packages)
	}
	return count
}
