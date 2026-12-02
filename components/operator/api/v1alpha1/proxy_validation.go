package v1alpha1

import (
	"fmt"
	"net/url"
	"regexp"
	"strings"
)

// ProxyURLPattern is the allowed shape for RegistryProxy.spec.proxy.url.
//
// It admits an absolute http/https URL (host, optional port, optional
// path/query) and deliberately EXCLUDES the strvals/YAML metacharacters
// `, = [ "` and whitespace from every character class, so a value that
// matches this pattern cannot smuggle a Helm --set override or break out of
// a YAML scalar. The pattern uses only features common to Go RE2 and the
// apiserver's ECMA262 validation (anchors, character classes, quantifiers,
// grouping) so a single literal drives both the kubebuilder CRD marker and
// the runtime regexp.
//
// Keep this value character-for-character in sync with the
// +kubebuilder:validation:Pattern marker on RegistryProxySpecProxy.URL.
const ProxyURLPattern = `^https?://[A-Za-z0-9._~%-]+(:[0-9]+)?(/[A-Za-z0-9._~%!$&'()*+;:@/?&-]*)?$`

// ProxyLocationIDPattern is the allowed shape for
// RegistryProxy.spec.proxy.locationID. It is a conservative allowlist of
// characters safe to place in the SAP-Connectivity-SCC-Location_ID HTTP
// header and in a Helm --set value: letters, digits, dot, underscore, dash.
// Empty is allowed because the field is optional.
//
// Keep this value character-for-character in sync with the
// +kubebuilder:validation:Pattern marker on RegistryProxySpecProxy.LocationID.
const ProxyLocationIDPattern = `^[A-Za-z0-9._-]*$`

var (
	proxyURLRegexp        = regexp.MustCompile(ProxyURLPattern)
	proxyLocationIDRegexp = regexp.MustCompile(ProxyLocationIDPattern)
)

// proxyMetacharacters are the strvals/YAML-active characters that must never
// reach the Helm --set flag builder or the chart template through a proxy
// field. The CRD Pattern already excludes them; this reject-list is a
// defense-in-depth backstop for any caller that reaches the validators
// without the CRD schema having run (e.g. a raw apiserver write).
const proxyMetacharacters = "\r\n,=[\""

// ValidateProxyURL reports whether raw is a safe, well-formed Connectivity
// Proxy URL. Empty is allowed (the field is optional). A non-empty value must
// be an absolute http/https URL with a host, must match ProxyURLPattern, and
// must contain none of the strvals/YAML metacharacters. It returns a non-nil
// error describing the first violation.
func ValidateProxyURL(raw string) error {
	if raw == "" {
		return nil
	}
	if i := strings.IndexAny(raw, proxyMetacharacters); i >= 0 {
		return fmt.Errorf("invalid proxy.url: contains forbidden character %q", raw[i])
	}
	u, err := url.ParseRequestURI(raw)
	if err != nil {
		return fmt.Errorf("invalid proxy.url: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("invalid proxy.url: scheme must be http or https, got %q", u.Scheme)
	}
	if u.Host == "" {
		return fmt.Errorf("invalid proxy.url: missing host")
	}
	if !proxyURLRegexp.MatchString(raw) {
		return fmt.Errorf("invalid proxy.url: %q does not match the allowed pattern", raw)
	}
	return nil
}

// ValidateProxyLocationID reports whether raw is a safe Connectivity location
// ID. Empty is allowed. A non-empty value must match ProxyLocationIDPattern
// and contain none of the strvals/YAML metacharacters (the latter is implied
// by the pattern but checked explicitly as a backstop). It returns a non-nil
// error describing the first violation.
func ValidateProxyLocationID(raw string) error {
	if raw == "" {
		return nil
	}
	if i := strings.IndexAny(raw, proxyMetacharacters); i >= 0 {
		return fmt.Errorf("invalid proxy.locationID: contains forbidden character %q", raw[i])
	}
	if !proxyLocationIDRegexp.MatchString(raw) {
		return fmt.Errorf("invalid proxy.locationID: %q does not match the allowed pattern", raw)
	}
	return nil
}
