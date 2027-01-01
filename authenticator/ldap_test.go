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
	"crypto/tls"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"
	"github.com/sftpgo/sdk"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	baseDN                = "dc=glauth,dc=com"
	username              = "cn=serviceuser,dc=glauth,dc=com"
	password              = "mysecret"
	searchQuery           = "(&(objectClass=*)(uid=%username%))"
	groupAttribute        = "memberOf"
	primaryGroupPrefix    = "sftpgo_primary"
	secondaryGroupPrefix  = "sftpgo_secondary"
	membershipGroupPrefix = "sftpgo_membership"
	user1                 = "user1"
	user2                 = "user2"
	caCRT                 = `-----BEGIN CERTIFICATE-----
MIIE5jCCAs6gAwIBAgIBATANBgkqhkiG9w0BAQsFADATMREwDwYDVQQDEwhDZXJ0
QXV0aDAeFw0yMzAxMDMxMDIwNDdaFw0zMzAxMDMxMDMwNDZaMBMxETAPBgNVBAMT
CENlcnRBdXRoMIICIjANBgkqhkiG9w0BAQEFAAOCAg8AMIICCgKCAgEAxq6Wl1Ih
hgvGdM8M2IVI7dwnv3yShJygZsnREQSEW0xeWJL5DtNeHCME5WByFUAlZKpePtW8
TNwln9DYDtgNSMiWwvO/wR0mXsyU8Ma4ZBMlX0oOkWo1Ff/M/u8YY9X78Vvwdt62
Yt7QmU5oUUW2HdAgh4AlhKJSjm3t0uDP5s54uvueL5bjChHwEb1ZGOtST9Zt86cj
YA/xtVHnDXCJbhohpzQI6dK96NegONZVDaxEohVCyYYOgI1I14Bxu0ZCMm5GjwoO
QohnUfEJ+BRgZqFpbsnYCE+PoVayVVFoLA+GMeqbQ2SHej1Pr1K0dbjUz6SAk8/+
DL7h8d+YAtflATsMtdsVJ4WzEfvZbSbiYKYmlVC6zk6ooXWadvQ5+aezVes9WMpH
YnAoScuKoeerRuKlsSU7u+XCmy/i7Hii5FwMrSvIL2GLtVE+tJFCTABA55OWZikt
ULMQfg3P2Hk3GFIE35M10mSjKQkGhz06WC5UQ7f2Xl9GzO6PqRSorzugewgMK6L4
SnN7XBFnUHHqx1bWNkUG8NPYB6Zs7UDHygemTWxqqxun43s501DNTSunCKIhwFbt
1ol5gOvYAFG+BXxnggBT815Mgz1Zht3S9CuprAgz0grNEwAYjRTm1PSaX3t8I1kv
oUUuMF6BzWLHJ66uZKOCsPs3ouGq+G3GfWUCAwEAAaNFMEMwDgYDVR0PAQH/BAQD
AgEGMBIGA1UdEwEB/wQIMAYBAf8CAQAwHQYDVR0OBBYEFCj8lmcR7loB9zAP/feo
t1eIHWmIMA0GCSqGSIb3DQEBCwUAA4ICAQCu46fF0Tr2tZz1wkYt2Ty3OU77jcG9
zYU/7uxPqPC8OYIzQJrumXKLOkTYJXJ7k+7RQdsn/nbxdH1PbslNDD3Eid/sZsF/
dFdGR1ZYwXVQbpYwEd19CvJTALn9CyAZpMS8J2RJrmdScAeSSb0+nAGTYP7GvPm+
8ktOnrz3w8FtzTw+seuCW/DI/5UpfC9Jf+i/3XgxDozXWNW6YNOIw/CicyaqbBTk
5WFcJ0WJN+8qQurw8n+sOvQcNsuDTO7K3Tqu0wGTDUQKou7kiMX0UISRvd8roNOl
zvvokNQe4VgCGQA+Y2SxvSxVG1BaymYeNw/0Yxm7QiKSUI400V1iKIcpnIvIedJR
j2bGIlslVSV/P6zkRuF1srRVxTxSf1imEfs8J8mMhHB6DkOsP4Y93z5s6JZ0sPiM
eOb0CVKul/e1R0Kq23AdPf5eUv63RhfmokN1OsdarRKMFyHphWMxqGJXsSvRP+dl
3DaKeTDx/91OSWiMc+glHHKKJveMYQLeJ7GXmcxhuoBm6o4Coowgw8NFKMCtAsp0
ktvsQuhB3uFUterw/2ONsOChx7Ybu36Zk47TKBpktfxDQ578TVoZ7xWSAFqCPHvx
A5VSwAg7tdBvORfqQjhiJRnhwr50RaNQABTLS0l5Vsn2mitApPs7iKiIts2ieWsU
EsdgvPZR2e5IkA==
-----END CERTIFICATE-----`
)

var (
	ldapURL          = []string{"ldap://localhost:3893"}
	ldapsURL         = []string{"ldaps://localhost:3894"}
	multipleLDAPURLs = []string{"ldap://localhost:3893", "ldap://localhost:3895"}
)

func TestLDAPAuthenticator(t *testing.T) {
	baseDir := filepath.Clean(os.TempDir())
	auth, err := NewAuthenticator(getConfig(ldapURL, baseDN, username, password, 0, false, baseDir, 2, searchQuery,
		[]string{groupAttribute}, nil, primaryGroupPrefix, secondaryGroupPrefix, membershipGroupPrefix,
		true, 0))
	require.NoError(t, err)
	require.Nil(t, auth.tlsConfig.RootCAs)

	_, err = auth.CheckUserAndPass(user1, "wrong", "", "", nil)
	require.Error(t, err)
	e, ok := err.(*ldap.Error)
	require.True(t, ok)
	require.Equal(t, uint16(ldap.LDAPResultInvalidCredentials), e.ResultCode)
	auth.SFTPGoUserRequirements = 1
	_, err = auth.CheckUserAndPass(user1, password, "", "", []byte(`{"username":"user1"}`))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "LDAP users not defined in SFTPGo are not allowed")

	auth.SFTPGoUserRequirements = 0
	userJSON, err := auth.CheckUserAndPass(user1, password, "", "", []byte(`{"username":"user1"}`))
	require.NoError(t, err)
	var user sdk.User
	err = json.Unmarshal(userJSON, &user)
	require.NoError(t, err)
	require.Equal(t, 1, user.Status)
	require.Equal(t, filepath.Join(baseDir, user1), user.HomeDir)
	require.Len(t, user.Groups, 2)
	// empty password
	_, err = auth.CheckUserAndPass(user1, "", "", "", nil)
	require.ErrorIs(t, err, errInvalidCredentials)
	// wrong password
	_, err = auth.CheckUserAndPass(user1, "wrong", "", "", nil)
	require.Error(t, err)
	e, ok = err.(*ldap.Error)
	require.True(t, ok)
	require.Equal(t, uint16(ldap.LDAPResultInvalidCredentials), e.ResultCode)
	// auth ok
	userJSON, err = auth.CheckUserAndPass(user1, password, "", "", userJSON)
	require.NoError(t, err)
	err = json.Unmarshal(userJSON, &user)
	require.NoError(t, err)
	require.Equal(t, 1, user.Status)
	require.Equal(t, filepath.Join(baseDir, user1), user.HomeDir)
	require.Len(t, user.Groups, 2)
	// auth with a different user
	userJSON, err = auth.CheckUserAndPass(user2, password, "", "", []byte(`{"username":"user2"}`))
	require.NoError(t, err)
	user = sdk.User{}
	err = json.Unmarshal(userJSON, &user)
	require.NoError(t, err)
	require.Equal(t, 1, user.Status)
	require.Equal(t, filepath.Join(baseDir, user2), user.HomeDir)
	require.Len(t, user.Groups, 1)
	// test keyboard interactive authentication
	_, err = auth.CheckUserAndKeyboardInteractive("missing user", "", "", nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "does not exist")
	userJSON, err = auth.CheckUserAndKeyboardInteractive(user1, "", "", userJSON)
	require.NoError(t, err)
	err = json.Unmarshal(userJSON, &user)
	require.NoError(t, err)
	require.Equal(t, 1, user.Status)
	require.Len(t, user.Groups, 2)
	_, _, _, _, _, err = auth.SendKeyboardAuthRequest("", user1, "", "", nil, nil, 1)
	require.NoError(t, err)
	_, _, _, res, _, err := auth.SendKeyboardAuthRequest("", user1, "", "", []string{password}, nil, 2)
	require.NoError(t, err)
	require.Equal(t, 1, res)
	// wrong password
	_, _, _, _, _, err = auth.SendKeyboardAuthRequest("", user1, "", "", []string{"wrong"}, nil, 2)
	require.Error(t, err)
	e, ok = err.(*ldap.Error)
	require.True(t, ok)
	require.Equal(t, uint16(ldap.LDAPResultInvalidCredentials), e.ResultCode)
	// empty password
	_, _, _, _, _, err = auth.SendKeyboardAuthRequest("", user1, "", "", []string{""}, nil, 2)
	require.ErrorIs(t, err, errInvalidCredentials)
	_, _, _, _, _, err = auth.SendKeyboardAuthRequest("", user1, "", "", []string{"wrong"}, nil, 2)
	require.Error(t, err)
	e, ok = err.(*ldap.Error)
	require.True(t, ok)
	require.Equal(t, uint16(ldap.LDAPResultInvalidCredentials), e.ResultCode)
	_, _, _, res, _, err = auth.SendKeyboardAuthRequest("", user1, "", "", []string{password}, nil, 2)
	require.NoError(t, err)
	require.Equal(t, 1, res)
	// no group
	_, err = auth.CheckUserAndPass("serviceuser", password, "", "", []byte(`{"username":"serviceuser"}`))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "users without group membership are not allowed")
}

func TestAuthFromCache(t *testing.T) {
	baseDir := filepath.Clean(os.TempDir())
	auth, err := NewAuthenticator(getConfig(ldapURL, baseDN, username, password, 0, false, baseDir, 2, searchQuery,
		nil, nil, "", "", "", false, 0))
	require.NoError(t, err)
	require.Nil(t, auth.tlsConfig.RootCAs)
	require.NotNil(t, auth.cache)
	defer auth.cache.stopCleanupTicker()

	userJSON, err := auth.CheckUserAndPass(user1, password, "", "", []byte(`{"username":"user1"}`))
	require.NoError(t, err)
	var user sdk.User
	err = json.Unmarshal(userJSON, &user)
	require.NoError(t, err)
	require.Equal(t, 1, user.Status)
	require.Equal(t, filepath.Join(baseDir, user1), user.HomeDir)
	require.Len(t, user.Groups, 0)
	// empty password
	_, err = auth.CheckUserAndPass(user1, "", "", "", nil)
	require.ErrorIs(t, err, errInvalidCredentials)
	// error from cache
	_, err = auth.CheckUserAndPass(user1, "wrong", "", "", nil)
	require.ErrorIs(t, err, errInvalidCredentials)
	// auth ok from cache
	userJSON, err = auth.CheckUserAndPass(user1, password, "", "", userJSON)
	require.NoError(t, err)
	require.Nil(t, userJSON)
	// test keyboard interactive authentication
	_, err = auth.CheckUserAndKeyboardInteractive("missing user", "", "", nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "does not exist")
	userJSON, err = auth.CheckUserAndKeyboardInteractive(user1, "", "", userJSON)
	require.NoError(t, err)
	require.Nil(t, userJSON)
	_, _, _, _, _, err = auth.SendKeyboardAuthRequest("", user1, "", "", nil, nil, 1)
	require.NoError(t, err)
	_, _, _, res, _, err := auth.SendKeyboardAuthRequest("", user1, "", "", []string{password}, nil, 2)
	require.NoError(t, err)
	require.Equal(t, 1, res)
	// wrong password
	_, _, _, _, _, err = auth.SendKeyboardAuthRequest("", user1, "", "", []string{"wrong"}, nil, 2)
	require.ErrorIs(t, err, errInvalidCredentials)
	// empty password
	_, _, _, _, _, err = auth.SendKeyboardAuthRequest("", user1, "", "", []string{""}, nil, 2)
	require.ErrorIs(t, err, errInvalidCredentials)
	found := auth.cache.Has(user1)
	require.True(t, found)
	// wait for cache expiration
	time.Sleep(2100 * time.Millisecond)
	found = auth.cache.Has(user1)
	require.False(t, found)
	// keyboard interactive auth with no cache
	_, _, _, res, _, err = auth.SendKeyboardAuthRequest("", user1, "", "", []string{password}, nil, 2)
	require.NoError(t, err)
	require.Equal(t, 1, res)
	found = auth.cache.Has(user1)
	require.True(t, found)
	// keyboard interactive auth from cache
	_, _, _, res, _, err = auth.SendKeyboardAuthRequest("", user1, "", "", []string{password}, nil, 2)
	require.NoError(t, err)
	require.Equal(t, 1, res)
}

func TestPreserveUserChanges(t *testing.T) {
	auth, err := NewAuthenticator(getConfig(ldapURL, baseDN, username, password, 0, false, "", 0, searchQuery,
		[]string{groupAttribute}, nil, primaryGroupPrefix, secondaryGroupPrefix, membershipGroupPrefix,
		false, 0))
	require.NoError(t, err)
	userJSON, err := auth.CheckUserAndPass(user1, password, "", "", []byte(`{"username":"user1"}`))
	require.NoError(t, err)
	var user sdk.User
	err = json.Unmarshal(userJSON, &user)
	require.NoError(t, err)
	require.Equal(t, 1, user.Status)
	require.Len(t, user.Groups, 2)
	user.ID = 1
	user.Password = password
	userJSON, err = json.Marshal(user)
	require.NoError(t, err)
	userJSON, err = auth.CheckUserAndPass(user1, password, "", "", userJSON)
	require.NoError(t, err)
	require.Nil(t, userJSON)
	// keyboard interactive
	userJSON, err = json.Marshal(user)
	require.NoError(t, err)
	userJSON, err = auth.CheckUserAndKeyboardInteractive(user1, "", "", userJSON)
	require.NoError(t, err)
	require.Nil(t, userJSON)
	// users who only use keyboard interactive have no stored password
	user.Password = ""
	userJSON, err = json.Marshal(user)
	require.NoError(t, err)
	userJSON, err = auth.CheckUserAndKeyboardInteractive(user1, "", "", userJSON)
	require.NoError(t, err)
	require.Nil(t, userJSON)
}

func TestPreserveUnknownFields(t *testing.T) {
	a := LDAPAuthenticator{
		GroupAttributes:    []string{groupAttribute},
		PrimaryGroupPrefix: primaryGroupPrefix,
	}
	userJSON := []byte(`{"id":1,"username":"user1","password":"pwd","status":1,"home_dir":"/home/user1",` +
		`"permissions":{"/":["list"]},"quota_size":9007199254740993,"new_field":{"a":[1,null]},` +
		`"groups":[{"name":"sftpgo_primary_old","type":1,"new_field":"g"}],` +
		`"filters":{"web_client":["mfa-disabled"],"max_upload_file_size":9007199254740993,"new_field":"f"},` +
		`"virtual_folders":[{"name":"folder","virtual_path":"/vdir","new_field":"v"}],` +
		`"filesystem":{"provider":1,"new_field":true}}`)
	attributes := []*ldap.EntryAttribute{
		{Name: groupAttribute, Values: []string{"cn=sftpgo_primary_new,dc=glauth,dc=com"}},
	}
	webClient := `"web_client":["mfa-disabled","password-change-disabled","password-reset-disabled"]`

	res, err := a.getUser(userJSON, attributes)
	require.NoError(t, err)
	expected := strings.Replace(string(userJSON), `"web_client":["mfa-disabled"]`, webClient, 1)
	assert.JSONEq(t, strings.Replace(expected, `{"name":"sftpgo_primary_old","type":1,"new_field":"g"}`,
		`{"name":"sftpgo_primary_new","type":1}`, 1), string(res))
	assert.Equal(t, 2, strings.Count(string(res), "9007199254740993"))
	// without a group mapping the groups are preserved too
	a.PrimaryGroupPrefix = ""
	res, err = a.getUser(userJSON, attributes)
	require.NoError(t, err)
	assert.JSONEq(t, expected, string(res))
	// a new user without filters
	a.BaseDir = filepath.Clean(os.TempDir())
	for _, filters := range []string{"", `,"filters":null`, `,"filters":{}`} {
		res, err = a.getUser([]byte(`{"username":"user1"`+filters+`}`), attributes)
		require.NoError(t, err)
		var user sdk.User
		require.NoError(t, json.Unmarshal(res, &user))
		assert.Equal(t, user1, user.Username)
		assert.Equal(t, 1, user.Status)
		assert.Equal(t, map[string][]string{"/": {"*"}}, user.Permissions)
		assert.Equal(t, filepath.Join(a.BaseDir, user1), user.HomeDir)
		assert.Equal(t, webClientPerms, user.Filters.WebClient)
	}
}

func TestLDAPS(t *testing.T) {
	auth, err := NewAuthenticator(getConfig(ldapsURL, baseDN, username, password, 0, true, "", 0, searchQuery,
		[]string{groupAttribute}, nil, primaryGroupPrefix, secondaryGroupPrefix, membershipGroupPrefix,
		false, 0))
	require.NoError(t, err)
	l, err := auth.connect()
	require.NoError(t, err)
	err = l.Close()
	require.NoError(t, err)
}

func TestLDAPConnectionErrors(t *testing.T) {
	auth, err := NewAuthenticator(getConfig([]string{"ldap://localhost:3892"}, baseDN, username, password, 0, true, "", 0, searchQuery,
		[]string{groupAttribute}, nil, primaryGroupPrefix, secondaryGroupPrefix, membershipGroupPrefix,
		false, 0))
	require.NoError(t, err)
	_, err = auth.CheckUserAndPass(user1, password, "", "", nil)
	require.Error(t, err)
	_, err = auth.CheckUserAndKeyboardInteractive(user1, "", "", nil)
	require.Error(t, err)
	_, _, _, _, _, err = auth.SendKeyboardAuthRequest("", user1, "", "", nil, nil, 2)
	require.Error(t, err)
}

func TestStartTLS(t *testing.T) {
	caPath, err := filepath.Abs(filepath.Join("..", "test", "glauth.crt"))
	require.NoError(t, err)
	newConfig := func(dialURLs []string, skipTLSVerify bool, caCertificates []string) *Config {
		return getConfig(dialURLs, baseDN, username, password, 1, skipTLSVerify, "", 0, searchQuery,
			[]string{groupAttribute}, caCertificates, primaryGroupPrefix, secondaryGroupPrefix, membershipGroupPrefix,
			false, 0)
	}
	for name, config := range map[string]*Config{
		"skip TLS verify":            newConfig(ldapURL, true, nil),
		"verified certificate":       newConfig(ldapURL, false, []string{caPath}),
		"ldaps URL, already secured": newConfig(ldapsURL, false, []string{caPath}),
	} {
		auth, err := NewAuthenticator(config)
		require.NoError(t, err, name)
		l, err := auth.connect()
		require.NoError(t, err, name)
		_, isTLS := l.TLSConnectionState()
		assert.True(t, isTLS, name)
		require.NoError(t, l.Close(), name)
	}
	auth, err := NewAuthenticator(newConfig(ldapURL, false, nil))
	require.NoError(t, err)
	_, err = auth.connect()
	require.ErrorContains(t, err, "certificate")
}

func TestGetStartTLSConfig(t *testing.T) {
	a := LDAPAuthenticator{tlsConfig: &tls.Config{MinVersion: tls.VersionTLS12}}
	for dialURL, serverName := range map[string]string{
		"ldap://dc01.example.com:389":  "dc01.example.com",
		"LDAP://dc01.example.com":      "dc01.example.com",
		"ldap://[::1]:389":             "::1",
		"ldap://192.168.1.5":           "192.168.1.5",
		"ldaps://dc01.example.com:636": "",
		"ldapi:///var/run/slapd/ldapi": "",
	} {
		assert.Equal(t, serverName, a.getStartTLSConfig(dialURL).ServerName, dialURL)
	}
	assert.Empty(t, a.tlsConfig.ServerName)
	a.tlsConfig.InsecureSkipVerify = true
	assert.Same(t, a.tlsConfig, a.getStartTLSConfig("ldap://dc01.example.com"))
}

func TestValidation(t *testing.T) {
	_, err := NewAuthenticator(getConfig(nil, "", "", "", 0, false, "", 0, "", nil, nil, "", "", "", false, 0))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "dial URL is required")
	_, err = NewAuthenticator(getConfig([]string{"", ""}, "", "", "", 0, false, "", 0, "", nil, nil, "", "", "", false, 0))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "dial URL is required")
	a := LDAPAuthenticator{
		DialURLs: ldapURL,
	}
	err = a.validate()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "base DN is required")
	a.BaseDN = "dc=mylab,dc=local"
	err = a.validate()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "username is required")
	a.Username = "username"
	err = a.validate()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "search query is required")
	a.SearchQuery = "(&(objectClass=user)(sAMAccountType=805306368)(sAMAccountName=username)))"
	err = a.validate()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "search query must contain the username placeholder")
	a.SearchQuery = "(&(objectClass=user)(sAMAccountType=805306368)(sAMAccountName=%username%)))"
	err = a.validate()
	require.NoError(t, err)
	a.BaseDir = "relative"
	err = a.validate()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "users base dir must be an absolute path")
	a.BaseDir = filepath.Clean(os.TempDir())
	a.PrimaryGroupPrefix = "group_"
	err = a.validate()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "group attributes not set, group prefixes are ineffective")
	a.PrimaryGroupPrefix = ""
	a.RequireGroups = true
	err = a.validate()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "group attributes are required")
	a.GroupAttributes = []string{"memberOf"}
	err = a.validate()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "at least a group prefix is required")
	a.PrimaryGroupPrefix = "sftpgo_primary"
	err = a.validate()
	require.NoError(t, err)
	// a prefix that is the beginning of a later one takes its groups
	a.SecondaryGroupPrefix = "sftpgo_"
	a.MembershipGroupPrefix = "sftpgo_membership"
	err = a.validate()
	require.ErrorContains(t, err, `the secondary group prefix "sftpgo_" also matches the groups meant for the membership group prefix`)
	a.MembershipGroupPrefix = "sftpgo_primary"
	err = a.validate()
	require.ErrorContains(t, err, "the primary group prefix")
	// a later prefix that is the beginning of an earlier one takes the remaining groups only
	a.SecondaryGroupPrefix = "sftpgo_secondary"
	a.MembershipGroupPrefix = "sftpgo_"
	err = a.validate()
	require.NoError(t, err)
	a.SecondaryGroupPrefix = ""
	a.MembershipGroupPrefix = ""
	a.DialURLs = []string{"ldap://1.2.3.4:389", "ldap://1.2.3.4:389", "ldap://1.2.3.5:389"}
	err = a.validate()
	require.NoError(t, err)
	assert.Len(t, a.DialURLs, 2)
	assert.Contains(t, a.DialURLs, "ldap://1.2.3.4:389")
	assert.Contains(t, a.DialURLs, "ldap://1.2.3.5:389")
	a.Cleanup()
}

func TestUnsupportedAuthMethods(t *testing.T) {
	a := LDAPAuthenticator{}
	_, err := a.CheckUserAndTLSCert(user1, "", "", "", nil)
	require.ErrorIs(t, err, errNotImplemented)
	_, err = a.CheckUserAndPublicKey(user2, "", "", "", nil)
	require.ErrorIs(t, err, errNotImplemented)
	_, _, _, _, _, err = a.SendKeyboardAuthRequest("", user1, "", "", nil, nil, 100)
	require.ErrorIs(t, err, errNotImplemented)
}

func TestUserToUpdate(t *testing.T) {
	u := &sdk.User{
		BaseUser: sdk.BaseUser{
			ID: 1,
		},
	}
	a := LDAPAuthenticator{
		GroupAttributes:        []string{"memberOf"},
		PrimaryGroupPrefix:     "sftpgo_primary",
		SFTPGoUserRequirements: 1,
	}
	res := a.isUserToUpdate(u, nil, "")
	require.False(t, res)
	a.SFTPGoUserRequirements = 0
	res = a.isUserToUpdate(u, nil, "")
	require.True(t, res)
	u.Password = password
	res = a.isUserToUpdate(u, nil, "")
	require.True(t, res)
	u.Filters.WebClient = []string{sdk.WebClientPasswordChangeDisabled, sdk.WebClientPasswordResetDisabled,
		sdk.WebClientShareNoPasswordDisabled}
	groups := []sdk.GroupMapping{
		{
			Name: "g1",
			Type: sdk.GroupTypePrimary,
		},
	}
	res = a.isUserToUpdate(u, groups, "")
	require.True(t, res)
	u.Groups = []sdk.GroupMapping{
		{
			Name: "g1",
			Type: sdk.GroupTypeSecondary,
		},
	}
	res = a.isUserToUpdate(u, groups, "")
	require.True(t, res)
	u.Groups = groups
	res = a.isUserToUpdate(u, groups, "")
	require.False(t, res)
	res = a.isUserToUpdate(u, nil, "")
	require.True(t, res)
	a.GroupAttributes = nil
	res = a.isUserToUpdate(u, nil, "")
	require.False(t, res)
	a.GroupAttributes = []string{"attr"}
	a.PrimaryGroupPrefix = ""
	res = a.isUserToUpdate(u, nil, "")
	require.False(t, res)
}

func TestGetCNFromDN(t *testing.T) {
	res := getCNFromDN("")
	assert.Empty(t, res)
	res = getCNFromDN("cn=test")
	assert.Equal(t, "test", res)
	res = getCNFromDN("test")
	assert.Equal(t, "test", res)
	res = getCNFromDN("")
	assert.Empty(t, res)
	res = getCNFromDN("cn=admin ,ou=users,dc=mylab,dc=local")
	assert.Equal(t, "admin", res)
	res = getCNFromDN("ou=first,ou=users,dc=mylab,dc=local")
	assert.Equal(t, "first", res)
	// escaped characters are decoded and the case is preserved
	res = getCNFromDN(`CN=Sales\, North,OU=Groups,DC=mylab,DC=local`)
	assert.Equal(t, "Sales, North", res)
	res = getCNFromDN(`CN=a\2Cb,DC=mylab,DC=local`)
	assert.Equal(t, "a,b", res)
	res = getCNFromDN(`CN=finance\ ,DC=mylab,DC=local`)
	assert.Equal(t, "finance ", res)
	res = getCNFromDN("Plain Value")
	assert.Equal(t, "Plain Value", res)
}

func TestLoadCACerts(t *testing.T) {
	caCrtPath := "testcacrt"
	_, err := NewAuthenticator(getConfig(ldapURL, baseDN, username, password, 0, true, "", 0,
		searchQuery, nil, []string{caCrtPath}, "", "", "", false, 0))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "is not an absolute path")
	caCrtPath = filepath.Join(os.TempDir(), caCrtPath)
	_, err = NewAuthenticator(getConfig(ldapURL, baseDN, username, password, 0, true, "", 0,
		searchQuery, nil, []string{caCrtPath}, "", "", "", false, 0))
	require.ErrorIs(t, err, fs.ErrNotExist)
	err = os.WriteFile(caCrtPath, []byte(caCRT), 0600)
	require.NoError(t, err)
	auth, err := NewAuthenticator(getConfig(ldapURL, baseDN, username, password, 0, true, "", 0,
		searchQuery, nil, []string{caCrtPath}, "", "", "", false, 0))
	require.NoError(t, err)
	require.NotNil(t, auth.tlsConfig.RootCAs)
	err = os.Remove(caCrtPath)
	require.NoError(t, err)
}

func TestLDAPMonitor(t *testing.T) {
	auth, err := NewAuthenticator(getConfig(multipleLDAPURLs, baseDN, username, password, 0, false, "", 2, searchQuery,
		[]string{groupAttribute}, nil, primaryGroupPrefix, secondaryGroupPrefix, membershipGroupPrefix,
		true, 0))
	require.NoError(t, err)
	defer auth.Cleanup()

	assert.Len(t, auth.getDialURLs(), 2)
	auth.removeActiveDialURL(multipleLDAPURLs[0], nil)
	auth.removeActiveDialURL(multipleLDAPURLs[1], nil)

	auth.startMonitorTicker(100 * time.Millisecond)
	assert.Eventually(t, func() bool {
		return len(auth.getDialURLs()) == 1
	}, time.Second, 250*time.Millisecond)

	auth.removeActiveDialURL(multipleLDAPURLs[0], nil)
	auth.removeActiveDialURL(multipleLDAPURLs[1], nil)
	// no active URL, all defined urls will be returned
	assert.Len(t, auth.getDialURLs(), 2)
}

func TestConnectFailover(t *testing.T) {
	auth, err := NewAuthenticator(getConfig([]string{"ldap://localhost:3892", "ldap://localhost:3893"}, baseDN,
		username, password, 0, true, "", 0, searchQuery, []string{groupAttribute}, nil, primaryGroupPrefix,
		secondaryGroupPrefix, membershipGroupPrefix, false, 0))
	require.NoError(t, err)
	defer auth.Cleanup()

	l, err := auth.connect()
	require.NoError(t, err)
	err = l.Close()
	require.NoError(t, err)

	auth, err = NewAuthenticator(getConfig([]string{"ldap://localhost:3891", "ldap://localhost:3892"}, baseDN,
		username, password, 0, true, "", 0, searchQuery, []string{groupAttribute}, nil, primaryGroupPrefix,
		secondaryGroupPrefix, membershipGroupPrefix, false, 0))
	require.NoError(t, err)
	defer auth.Cleanup()

	_, err = auth.connect()
	require.Error(t, err)
}

func TestMultiAuthValidation(t *testing.T) {
	tempDir := t.TempDir()
	configFile := filepath.Join(tempDir, "config.json")
	_, err := NewMultiAuthenticator(configFile)
	require.ErrorIs(t, err, fs.ErrNotExist)
	err = os.WriteFile(configFile, []byte("not a json"), 0666)
	assert.NoError(t, err)
	_, err = NewMultiAuthenticator(configFile)
	require.ErrorContains(t, err, "invalid config file")

	err = os.WriteFile(configFile, []byte(`{"configs":[]}`), 0666)
	assert.NoError(t, err)
	_, err = NewMultiAuthenticator(configFile)
	require.ErrorContains(t, err, "no configurations defined")
	err = os.WriteFile(configFile, []byte(`{"configs":[{}]}`), 0666)
	assert.NoError(t, err)
	_, err = NewMultiAuthenticator(configFile)
	require.ErrorContains(t, err, "unable to create authenticator")

	c := multiAuthConfig{
		LRUCacheSize: 120,
	}
	c.Configs = append(c.Configs, *getConfig(ldapURL, baseDN, username, password, 0, false, "", 0, searchQuery,
		nil, nil, "", "", "", false, 0))

	data, err := json.Marshal(c)
	require.NoError(t, err)
	err = os.WriteFile(configFile, data, 0666)
	assert.NoError(t, err)
	_, err = NewMultiAuthenticator(configFile)
	assert.NoError(t, err)
}

func TestMultiAuthenticators(t *testing.T) {
	tempDir := t.TempDir()
	configFile := filepath.Join(tempDir, "config.json")
	c := multiAuthConfig{
		LRUCacheSize: 120,
	}
	c.Configs = append(c.Configs, *getConfig([]string{"ldap://localhost:3898"}, baseDN, username, password, 0, false,
		tempDir, 0, searchQuery, []string{groupAttribute}, nil, primaryGroupPrefix, secondaryGroupPrefix,
		membershipGroupPrefix, true, 0))
	c.Configs = append(c.Configs, *getConfig(ldapURL, baseDN, username, password, 0, false, tempDir, 0, searchQuery,
		[]string{groupAttribute}, nil, primaryGroupPrefix, secondaryGroupPrefix, membershipGroupPrefix,
		true, 0))

	data, err := json.Marshal(c)
	require.NoError(t, err)
	err = os.WriteFile(configFile, data, 0666)
	assert.NoError(t, err)
	auth, err := NewMultiAuthenticator(configFile)
	require.NoError(t, err)

	userJSON, err := auth.CheckUserAndPass(user1, password, "", "", []byte(`{"username":"user1"}`))
	require.NoError(t, err)
	var user sdk.User
	err = json.Unmarshal(userJSON, &user)
	require.NoError(t, err)
	require.Equal(t, 1, user.Status)
	require.Equal(t, filepath.Join(tempDir, user1), user.HomeDir)
	require.Len(t, user.Groups, 2)
	// authenticate again, the cached node will be used directly
	_, err = auth.CheckUserAndPass(user1, password, "", "", []byte(`{"username":"user1"}`))
	require.NoError(t, err)
	// empty password
	_, err = auth.CheckUserAndPass(user1, "", "", "", nil)
	require.ErrorIs(t, err, errInvalidCredentials)
	// wrong password
	_, err = auth.CheckUserAndPass(user1, "wrong", "", "", nil)
	require.Error(t, err)
	e, ok := err.(*ldap.Error)
	require.True(t, ok)
	require.Equal(t, uint16(ldap.ErrorNetwork), e.ResultCode)
	// auth with a different user
	userJSON, err = auth.CheckUserAndPass(user2, password, "", "", []byte(`{"username":"user2"}`))
	require.NoError(t, err)
	user = sdk.User{}
	err = json.Unmarshal(userJSON, &user)
	require.NoError(t, err)
	require.Equal(t, 1, user.Status)
	require.Equal(t, filepath.Join(tempDir, user2), user.HomeDir)
	require.Len(t, user.Groups, 1)
	// test keyboard interactive authentication
	_, err = auth.CheckUserAndKeyboardInteractive("missing user", "", "", nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "does not exist")
	userJSON, err = auth.CheckUserAndKeyboardInteractive(user1, "", "", userJSON)
	require.NoError(t, err)
	err = json.Unmarshal(userJSON, &user)
	require.NoError(t, err)
	require.Equal(t, 1, user.Status)
	require.Len(t, user.Groups, 2)
	_, _, _, _, _, err = auth.SendKeyboardAuthRequest("", user1, "", "", nil, nil, 1)
	require.NoError(t, err)
	_, _, _, res, _, err := auth.SendKeyboardAuthRequest("", user1, "", "", []string{password}, nil, 2)
	require.NoError(t, err)
	require.Equal(t, 1, res)
	// wrong password
	_, _, _, _, _, err = auth.SendKeyboardAuthRequest("", user1, "", "", []string{"wrong"}, nil, 2)
	require.Error(t, err)
	e, ok = err.(*ldap.Error)
	require.True(t, ok)
	require.Equal(t, uint16(ldap.ErrorNetwork), e.ResultCode)
	// no group
	_, err = auth.CheckUserAndPass("serviceuser", password, "", "", []byte(`{"username":"serviceuser"}`))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "users without group membership are not allowed")
	// test unsupported methods
	_, err = auth.CheckUserAndPublicKey(user2, "", "", "", nil)
	require.ErrorIs(t, err, errNotImplemented)
	_, err = auth.CheckUserAndTLSCert(user1, "", "", "", nil)
	require.ErrorIs(t, err, errNotImplemented)
}

func TestMultiAuthenticatorsCache(t *testing.T) {
	tempDir := t.TempDir()
	configFile := filepath.Join(tempDir, "config.json")
	c := multiAuthConfig{}
	c.Configs = append(c.Configs, *getConfig(ldapURL, baseDN, username, password, 0, false, tempDir, 60,
		searchQuery, nil, nil, "", "", "", false, 0))
	c.Configs = append(c.Configs, *getConfig(ldapURL, baseDN, username, password, 0, false, tempDir, 60,
		searchQuery, []string{groupAttribute}, nil, primaryGroupPrefix, secondaryGroupPrefix, membershipGroupPrefix,
		true, 0))
	data, err := json.Marshal(c)
	require.NoError(t, err)
	err = os.WriteFile(configFile, data, 0666)
	require.NoError(t, err)
	auth, err := NewMultiAuthenticator(configFile)
	require.NoError(t, err)
	require.Len(t, auth.Authenticators, 2)
	require.NotNil(t, auth.Authenticators[0].cache)
	defer auth.Authenticators[0].cache.stopCleanupTicker()
	require.Nil(t, auth.Authenticators[1].cache)

	_, err = auth.Authenticators[0].CheckUserAndPass(user1, password, "", "", []byte(`{"username":"user1"}`))
	require.NoError(t, err)
	require.True(t, auth.Authenticators[0].cache.Has(user1))
	// the directory with group mapping does not use the cache of the other one
	_, err = auth.Authenticators[1].CheckUserAndPass(user1, "wrong", "", "", nil)
	require.Error(t, err)
	require.NotErrorIs(t, err, errInvalidCredentials)
	userJSON, err := auth.Authenticators[1].CheckUserAndPass(user1, password, "", "", []byte(`{"username":"user1"}`))
	require.NoError(t, err)
	var user sdk.User
	err = json.Unmarshal(userJSON, &user)
	require.NoError(t, err)
	require.Len(t, user.Groups, 2)
}

func getConfig(dialURLs []string, baseDN, username, password string, startTLS int, skipTLSVerify bool,
	baseDir string, cacheTime int, searchQuery string, groupAttributes, caCertificates []string,
	primaryGroupPrefix, secondaryGroupPrefix, membershipGroupPrefix string, requiresGroup bool,
	sftpgoUserRequirements int,
) *Config {
	return &Config{
		DialURLs:               dialURLs,
		BaseDN:                 baseDN,
		Username:               username,
		Password:               password,
		StartTLS:               startTLS,
		SkipTLSVerify:          skipTLSVerify,
		BaseDir:                baseDir,
		CacheTime:              cacheTime,
		SearchQuery:            searchQuery,
		GroupAttributes:        groupAttributes,
		CACertificates:         caCertificates,
		PrimaryGroupPrefix:     primaryGroupPrefix,
		SecondaryGroupPrefix:   secondaryGroupPrefix,
		MembershipGroupPrefix:  membershipGroupPrefix,
		RequireGroups:          requiresGroup,
		SFTPGoUserRequirements: sftpgoUserRequirements,
	}
}

func TestHomeGroupMapping(t *testing.T) {
	baseDir := filepath.Join(filepath.Clean(os.TempDir()), "ftp")
	a := LDAPAuthenticator{
		DialURLs:           ldapURL,
		BaseDN:             "dc=mylab,dc=local",
		Username:           "username",
		SearchQuery:        "(&(objectClass=user)(sAMAccountName=%username%)))",
		GroupAttributes:    []string{groupAttribute},
		PrimaryGroupPrefix: primaryGroupPrefix,
		HomeGroupPrefix:    "sftpgo_home_",
	}
	err := a.validate()
	require.ErrorContains(t, err, "a users base dir is required")
	a.BaseDir = baseDir
	a.SFTPGoUserRequirements = 1
	err = a.validate()
	require.ErrorContains(t, err, "require users managed by the plugin")
	a.SFTPGoUserRequirements = 0
	a.HomeGroupPrefix = primaryGroupPrefix + "_home_"
	err = a.validate()
	require.ErrorContains(t, err, "also matches the groups meant for the home group prefix")
	a.HomeGroupPrefix = "sftpgo_"
	require.NoError(t, a.validate())
	a.HomeGroupPrefix = "sftpgo_home_"
	require.NoError(t, a.validate())
	a.GroupAttributes = nil
	a.PrimaryGroupPrefix = ""
	err = a.validate()
	require.ErrorContains(t, err, "group attributes not set")
	a.GroupAttributes = []string{groupAttribute, "otherAttribute"}
	a.PrimaryGroupPrefix = primaryGroupPrefix
	require.NoError(t, a.validate())

	getUser := func(u sdk.User, groups ...string) (*sdk.User, error) {
		values := make([]string, 0, len(groups))
		for _, g := range groups {
			values = append(values, "cn="+g+",dc=glauth,dc=com")
		}
		attributes := []*ldap.EntryAttribute{{Name: groupAttribute, Values: values}}
		userAsJSON, err := json.Marshal(u)
		require.NoError(t, err)
		res, err := a.getUser(userAsJSON, attributes)
		if err != nil || res == nil {
			return nil, err
		}
		var result sdk.User
		require.NoError(t, json.Unmarshal(res, &result))
		return &result, nil
	}
	// a new user gets the home of its group instead of the one from the username
	newUser := sdk.User{BaseUser: sdk.BaseUser{Username: user1, Status: 1}}
	created, err := getUser(newUser, "sftpgo_primary_g1", "sftpgo_home_finance")
	require.NoError(t, err)
	assert.Equal(t, filepath.Join(baseDir, "finance"), created.HomeDir)
	require.Len(t, created.Groups, 1)
	// the same group listed by two attributes is a single match
	attributes := []*ldap.EntryAttribute{
		{Name: groupAttribute, Values: []string{"cn=sftpgo_home_finance,dc=glauth,dc=com"}},
		{Name: "otherAttribute", Values: []string{"cn=SFTPGo_Home_Finance,dc=glauth,dc=com"}},
	}
	userAsJSON, err := json.Marshal(newUser)
	require.NoError(t, err)
	res, err := a.getUser(userAsJSON, attributes)
	require.NoError(t, err)
	require.NotNil(t, res)
	// no home group or more than one refuse the login
	_, err = getUser(newUser, "sftpgo_primary_g1")
	require.ErrorContains(t, err, "matches 0 home groups")
	_, err = getUser(newUser, "sftpgo_home_finance", "sftpgo_home_sales")
	require.ErrorContains(t, err, "matches 2 home groups")
	// names that some storage reads as another directory, or non-ASCII ones, refuse the login
	for _, name := range []string{"sftpgo_home_", "sftpgo_home_.", "sftpgo_home_..", "sftpgo_home_a/b",
		"sftpgo_home_../x", `sftpgo_home_a\\b`, "sftpgo_home_financ~1", "sftpgo_home_finance::$index_allocation",
		"sftpgo_home_finance.", `sftpgo_home_finance\ `, "sftpgo_home_contabilità", "sftpgo_home_\u212Aeys",
		"sftpgo_home_\u0130nfo", "sftpgo_home_a\tb"} {
		_, err = getUser(newUser, name)
		require.ErrorContains(t, err, "is not a valid directory name", name)
	}
	// the name is converted to lower case and DN escapes are decoded
	created, err = getUser(newUser, "SFTPGo_Home_Finance")
	require.NoError(t, err)
	assert.Equal(t, filepath.Join(baseDir, "finance"), created.HomeDir)
	created, err = getUser(newUser, `sftpgo_home_sales\, north`)
	require.NoError(t, err)
	assert.Equal(t, filepath.Join(baseDir, "sales, north"), created.HomeDir)
	// two groups that differ after the escaped comma are distinct
	_, err = getUser(newUser, `sftpgo_home_sales\, north`, `sftpgo_home_sales\, south`)
	require.ErrorContains(t, err, "matches 2 home groups")
	// a stored user is moved to the home of its group and left alone once there
	stored := sdk.User{
		BaseUser: sdk.BaseUser{
			ID:       1,
			Username: user1,
			Password: password,
			Status:   1,
			HomeDir:  filepath.Join(baseDir, user1),
			Groups:   []sdk.GroupMapping{{Name: "sftpgo_primary_g1", Type: sdk.GroupTypePrimary}},
		},
	}
	stored.Filters.WebClient = []string{sdk.WebClientPasswordChangeDisabled, sdk.WebClientPasswordResetDisabled}
	updated, err := getUser(stored, "sftpgo_primary_g1", "sftpgo_home_finance")
	require.NoError(t, err)
	require.NotNil(t, updated)
	assert.Equal(t, filepath.Join(baseDir, "finance"), updated.HomeDir)
	stored.HomeDir = updated.HomeDir
	updated, err = getUser(stored, "sftpgo_primary_g1", "sftpgo_home_finance")
	require.NoError(t, err)
	assert.Nil(t, updated)
	updated, err = getUser(stored, "sftpgo_primary_g1", "sftpgo_home_sales")
	require.NoError(t, err)
	require.NotNil(t, updated)
	assert.Equal(t, filepath.Join(baseDir, "sales"), updated.HomeDir)
	// without the mapping the stored home is preserved
	a.HomeGroupPrefix = ""
	updated, err = getUser(stored, "sftpgo_primary_g1", "sftpgo_home_sales")
	require.NoError(t, err)
	assert.Nil(t, updated)
}

func TestPrefixMatchingOrder(t *testing.T) {
	a := LDAPAuthenticator{
		DialURLs:              []string{"ldap://127.0.0.1:389"},
		BaseDN:                baseDN,
		Username:              username,
		SearchQuery:           searchQuery,
		GroupAttributes:       []string{groupAttribute},
		PrimaryGroupPrefix:    "sftpgo_p_",
		SecondaryGroupPrefix:  "sftpgo_s_",
		MembershipGroupPrefix: "sftpgo_",
		BaseDir:               filepath.Join(filepath.Clean(os.TempDir()), "ftp"),
	}
	require.NoError(t, a.validate())
	userAsJSON, err := json.Marshal(sdk.User{BaseUser: sdk.BaseUser{Username: "user"}})
	require.NoError(t, err)
	attributes := []*ldap.EntryAttribute{{Name: groupAttribute, Values: []string{
		"cn=sftpgo_p_1,dc=glauth,dc=com", "cn=sftpgo_s_1,dc=glauth,dc=com", "cn=sftpgo_x,dc=glauth,dc=com",
	}}}
	res, err := a.getUser(userAsJSON, attributes)
	require.NoError(t, err)
	var user sdk.User
	require.NoError(t, json.Unmarshal(res, &user))
	assert.Equal(t, []sdk.GroupMapping{
		{Name: "sftpgo_p_1", Type: sdk.GroupTypePrimary},
		{Name: "sftpgo_s_1", Type: sdk.GroupTypeSecondary},
		{Name: "sftpgo_x", Type: sdk.GroupTypeMembership},
	}, user.Groups)
}
