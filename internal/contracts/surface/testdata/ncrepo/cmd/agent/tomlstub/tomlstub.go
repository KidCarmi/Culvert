// Package tomlstub stands in for a TOML decoder so the fixture needs no
// module download. The tests map it as a decoder package.
package tomlstub

// Decode is a decoder entry point.
func Decode(data string, v any) error { return nil }
