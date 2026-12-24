package main

import (
	"errors"
	"flag"
	"fmt"
	"strings"

	"agentic-agent/internal/pki"
)

func runLocalMITMCommand(arguments []string) error {
	if len(arguments) == 0 || arguments[0] != "init" {
		return errors.New("local-mitm command must be init")
	}
	flags := flag.NewFlagSet("guard local-mitm init", flag.ContinueOnError)
	directory := flags.String("dir", "", "local MITM CA directory")
	terminalID := flags.String("terminal-id", "", "terminal identity embedded in the local CA subject")
	if err := flags.Parse(arguments[1:]); err != nil {
		return err
	}
	if strings.TrimSpace(*directory) == "" {
		return errors.New("--dir is required")
	}
	authority, err := pki.EnsureLocalAuthority(*directory, *terminalID)
	if err != nil {
		return err
	}
	fmt.Printf("local_mitm_ca=%s\n", authority.CertPath)
	fmt.Printf("local_mitm_key=%s\n", authority.KeyPath)
	return nil
}
