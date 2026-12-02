package v1alpha1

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
