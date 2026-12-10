package checks

import (
	"context"
	"errors"
	"os"
	"testing"
)

// TestMain points the vulnerability and license databases at a closed local
// port: unit tests never reach the internet, and checks fall back to their
// offline behaviour. Tests that need answers start a stub and override these.
func TestMain(m *testing.M) {
	osvAPI = "http://127.0.0.1:9"
	depsDevAPI = "http://127.0.0.1:9"
	doh = func(context.Context, string, string) (dohAnswer, error) {
		return dohAnswer{}, errors.New("no network in unit tests")
	}
	os.Exit(m.Run())
}
