package httprule

// Rule is one authoring exemption: omitted fields mean any; set fields AND.
// A leading ! negates any pattern. A missing header or cookie matches as an empty value, except that an
// empty header or cookie pattern means the name is present.
type Rule struct {
	Method  string            `json:"method,omitempty"`
	Path    string            `json:"path,omitempty"`
	Host    string            `json:"host,omitempty"`
	Headers map[string]string `json:"headers,omitempty"`
	Cookies map[string]string `json:"cookies,omitempty"`
}
