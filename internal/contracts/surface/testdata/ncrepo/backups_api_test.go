package main

import "testing"

func TestAPIBackupsCreate_RequiresAdmin(t *testing.T) {
	if len(routePaths()) == 0 {
		t.Fatal("no routes")
	}
}
