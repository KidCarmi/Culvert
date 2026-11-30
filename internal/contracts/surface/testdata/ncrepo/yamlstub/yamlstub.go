// Package yamlstub stands in for a YAML decoder so the fixture needs no
// module download. The tests map it as a decoder package.
package yamlstub

// Unmarshal is a decoder entry point.
func Unmarshal(b []byte, v any) error { return nil }
