package anolis

import "encoding/xml"

// repoMd is the repository index, repodata/repomd.xml.
type repoMd struct {
	Data []struct {
		Type     string `xml:"type,attr"`
		Location struct {
			Href string `xml:"href,attr"`
		} `xml:"location"`
	} `xml:"data"`
}

// updateInfo is the advisory file of one repository.
type updateInfo struct {
	XMLName xml.Name `xml:"updates"`
	Updates []update `xml:"update"`
}

type update struct {
	Type        string       `xml:"type,attr"`
	ID          string       `xml:"id"`
	Title       string       `xml:"title"`
	Issued      date         `xml:"issued"`
	Updated     date         `xml:"updated"`
	Severity    string       `xml:"severity"`
	Description string       `xml:"description"`
	References  []reference  `xml:"references>reference"`
	Collections []collection `xml:"pkglist>collection"`
}

type date struct {
	Date string `xml:"date,attr"`
}

type reference struct {
	ID    string `xml:"id,attr"`
	Type  string `xml:"type,attr"`
	CVSS3 string `xml:"cvss3,attr"`
}

type collection struct {
	Name     string       `xml:"name"`
	Packages []xmlPackage `xml:"package"`
}

type xmlPackage struct {
	Name    string `xml:"name,attr"`
	Epoch   string `xml:"epoch,attr"`
	Version string `xml:"version,attr"`
	Release string `xml:"release,attr"`
}

// Advisory is the published form of one ANSA advisory.
//
// It differs on purpose from the updateinfo shape of the Amazon, Rocky and
// Bottlerocket trees. vulnerability-db recognises Bottlerocket advisories by
// that shape, so releases that do not know this tree would store the packages
// as Bottlerocket packages. They skip this shape.
type Advisory struct {
	ID          string    `json:"id"`
	Title       string    `json:"title,omitempty"`
	Product     string    `json:"product"`
	Issued      string    `json:"issued,omitempty"`
	Updated     string    `json:"updated,omitempty"`
	Severity    string    `json:"severity,omitempty"`
	Description string    `json:"description,omitempty"`
	CVEs        []CVE     `json:"cves"`
	Packages    []Package `json:"packages"`
}

// CVE is one vulnerability that an advisory fixes.
type CVE struct {
	ID    string `json:"id"`
	CVSS3 string `json:"cvss3,omitempty"`
}

// Package is one fixed source or binary package. The same build is listed once
// for all architectures.
type Package struct {
	Name    string `json:"name"`
	Epoch   string `json:"epoch,omitempty"`
	Version string `json:"version"`
	Release string `json:"release"`
}
