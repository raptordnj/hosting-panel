package access

import (
	"encoding/xml"
	"fmt"
	"strings"
)

type fileZillaExport struct {
	XMLName  xml.Name         `xml:"FileZilla3"`
	Version  string           `xml:"version,attr"`
	Platform string           `xml:"platform,attr"`
	Servers  fileZillaServers `xml:"Servers"`
}

type fileZillaServers struct {
	Server fileZillaServer `xml:"Server"`
}

// fileZillaServer intentionally omits any <Pass> element so plaintext passwords
// or hashes can NEVER be embedded in downloaded FileZilla profiles.
type fileZillaServer struct {
	Host                string `xml:"Host"`
	Port                int    `xml:"Port"`
	Protocol            int    `xml:"Protocol"`
	Type                int    `xml:"Type"`
	User                string `xml:"User"`
	Logontype           int    `xml:"Logontype"`
	PasvMode            string `xml:"PasvMode,omitempty"`
	EncodingType        string `xml:"EncodingType"`
	BypassProxy         int    `xml:"BypassProxy"`
	Name                string `xml:"Name"`
	RemoteDir           string `xml:"RemoteDir,omitempty"`
	SyncBrowsing        int    `xml:"SyncBrowsing"`
	DirectoryComparison int    `xml:"DirectoryComparison"`
}

// RenderFileZillaXML generates a FileZilla 3 Site Manager XML profile using Logontype=2
// (Ask for password) with zero password embedded.
func RenderFileZillaXML(host string, account AccessAccount) ([]byte, error) {
	host = strings.TrimSpace(host)
	if host == "" {
		host = "localhost"
	}
	if containsControlChar(host) {
		return nil, fmt.Errorf("%w: invalid host %q", ErrInvalidInput, host)
	}
	if err := validateUsername(account.Username); err != nil {
		return nil, err
	}

	var (
		protoCode int
		port      int
		pasvMode  string
	)
	switch account.Protocol {
	case ProtocolFTPS:
		protoCode = 4 // Explicit FTP over TLS
		port = 21
		pasvMode = "MODE_PASSIVE"
	case ProtocolSFTP, ProtocolSSH, ProtocolSFTPFTPS:
		protoCode = 1 // SFTP - SSH File Transfer Protocol
		port = 22
	default:
		return nil, fmt.Errorf("%w: unsupported protocol %q for FileZilla profile", ErrInvalidInput, account.Protocol)
	}

	remoteDir := ""
	if account.HomeSubpath != "" {
		sub, err := validateHomeSubpath(account.HomeSubpath)
		if err != nil {
			return nil, err
		}
		if sub != "" {
			remoteDir = "/" + sub
		}
	}

	doc := fileZillaExport{
		Version:  "3.67.0",
		Platform: "*nix",
		Servers: fileZillaServers{
			Server: fileZillaServer{
				Host:                host,
				Port:                port,
				Protocol:            protoCode,
				Type:                0,
				User:                account.Username,
				Logontype:           2, // Ask for password — ZERO password embedded
				PasvMode:            pasvMode,
				EncodingType:        "Auto",
				BypassProxy:         0,
				Name:                fmt.Sprintf("%s@%s", account.Username, host),
				RemoteDir:           remoteDir,
				SyncBrowsing:        0,
				DirectoryComparison: 0,
			},
		},
	}

	encoded, err := xml.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("access: marshal filezilla xml: %w", err)
	}
	out := make([]byte, 0, len(xml.Header)+len(encoded)+1)
	out = append(out, []byte(xml.Header)...)
	out = append(out, encoded...)
	out = append(out, '\n')
	return out, nil
}
