package main

import (
	"strings"
	"testing"
)

func TestRunLocalMITMInitRequiresDirectory(t *testing.T) {
	err := runLocalMITMCommand([]string{"init"})
	if err == nil || !strings.Contains(err.Error(), "--dir") {
		t.Fatalf("error = %v", err)
	}
}
