//go:build !test

package main

const inkanDefault = true // look for Inkan in ~/Applications

// testVar is a variable only test builds obey.
func testVar(string) string { return "" }
