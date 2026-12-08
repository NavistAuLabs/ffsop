//go:build test

package main

import "os"

func init() {
	testDataDir = os.Getenv("OPCLI_TEST_DATA_DIR")
	if testDataDir == "" {
		panic("test builds need OPCLI_TEST_DATA_DIR")
	}
}

func testVar(name string) string { return os.Getenv(name) }

const inkanDefault = false // a test never finds the Inkan installed on the machine it runs on
