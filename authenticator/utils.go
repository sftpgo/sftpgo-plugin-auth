// Copyright (C) 2023 Nicola Murino
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published
// by the Free Software Foundation, version 3.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program. If not, see <https://www.gnu.org/licenses/>.

package authenticator

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"

	"github.com/go-ldap/ldap/v3"

	"github.com/sftpgo/sftpgo-plugin-auth/logger"
)

func contains[T comparable](elems []T, v T) bool {
	for _, s := range elems {
		if v == s {
			return true
		}
	}
	return false
}

func removeDuplicates(obj []string) []string {
	if len(obj) == 0 {
		return obj
	}
	seen := make(map[string]bool)
	validIdx := 0
	for _, item := range obj {
		if !seen[item] {
			seen[item] = true
			obj[validIdx] = item
			validIdx++
		}
	}
	return obj[:validIdx]
}

func updateUserJSON(userAsJSON []byte, fields map[string]any, webClient []string) ([]byte, error) {
	var user map[string]any
	decoder := json.NewDecoder(bytes.NewReader(userAsJSON))
	decoder.UseNumber()
	if err := decoder.Decode(&user); err != nil {
		return nil, err
	}
	filters, ok := user["filters"].(map[string]any)
	if !ok {
		filters = make(map[string]any)
	}
	filters["web_client"] = webClient
	user["filters"] = filters
	maps.Copy(user, fields)

	return json.Marshal(user)
}

func loadCACerts(caCertificates []string) (*x509.CertPool, error) {
	if len(caCertificates) == 0 {
		return nil, nil
	}
	rootCAs, err := x509.SystemCertPool()
	if err != nil {
		rootCAs = x509.NewCertPool()
	}
	for _, ca := range caCertificates {
		ca = filepath.Clean(ca)
		if !filepath.IsAbs(ca) {
			return nil, fmt.Errorf("CA certificate %q is not an absolute path", ca)
		}
		certs, err := os.ReadFile(ca)
		if err != nil {
			return nil, fmt.Errorf("unable to load CA certificate: %w", err)
		}
		if rootCAs.AppendCertsFromPEM(certs) {
			logger.AppLogger.Debug("CA certificate added to the trusted certificates", "path", ca)
		} else {
			return nil, fmt.Errorf("unable to add CA certificate %q to the trusted cetificates", ca)
		}
	}
	return rootCAs, nil
}

// getCNFromDN returns the value of the first RDN of dn, unescaped and in its
// original case. A value that does not parse as a DN is returned as is.
func getCNFromDN(dn string) string {
	if dn == "" {
		return ""
	}
	parsed, err := ldap.ParseDN(dn)
	if err == nil && len(parsed.RDNs) > 0 && len(parsed.RDNs[0].Attributes) > 0 {
		return parsed.RDNs[0].Attributes[0].Value
	}
	// See #13.
	return dn
}

func trimRunes(s string, n int) string {
	for i := range s {
		if n == 0 {
			return s[i:]
		}
		n--
	}
	return ""
}

func isValidHomeName(name string) bool {
	if name == "" {
		return false
	}
	for i := 0; i < len(name); i++ {
		switch c := name[i]; {
		case c < ' ' || c > '~':
			return false
		case c == '/' || c == '\\' || c == ':' || c == '~':
			return false
		}
	}
	last := name[len(name)-1]
	return last != '.' && last != ' '
}
