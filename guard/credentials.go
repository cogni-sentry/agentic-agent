package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"agentic-agent/internal/terminalcredentials"
)

func runCredentials(arguments []string) error {
	if len(arguments) == 0 || arguments[0] != "unpack" {
		return errors.New("usage: guard credentials unpack --package FILE --output-dir DIR [--password-file FILE]")
	}
	flags := flag.NewFlagSet("guard credentials unpack", flag.ContinueOnError)
	packagePath := flags.String("package", "", "encrypted AgenticGuard terminal credential package")
	outputDirectory := flags.String("output-dir", "", "directory for the decrypted CA, certificate, and key files")
	passwordFile := flags.String("password-file", "", "file containing the distribution password; stdin is used when omitted")
	if err := flags.Parse(arguments[1:]); err != nil {
		return err
	}
	if strings.TrimSpace(*packagePath) == "" || strings.TrimSpace(*outputDirectory) == "" {
		return errors.New("--package and --output-dir are required")
	}
	encoded, err := os.ReadFile(*packagePath)
	if err != nil {
		return fmt.Errorf("read credential package: %w", err)
	}
	password, err := readCredentialPassword(*passwordFile)
	if err != nil {
		return err
	}
	payload, err := terminalcredentials.DecryptPackage(encoded, password)
	if err != nil {
		return err
	}
	manifest, err := terminalcredentials.WritePackageFiles(payload, *outputDirectory)
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(manifest)
}

func readCredentialPassword(path string) (string, error) {
	var reader io.Reader = os.Stdin
	if strings.TrimSpace(path) != "" {
		file, err := os.Open(path)
		if err != nil {
			return "", fmt.Errorf("open password file: %w", err)
		}
		defer file.Close()
		reader = io.LimitReader(file, 4096)
	} else {
		fmt.Fprint(os.Stderr, "Credential package password: ")
	}
	buffered := bufio.NewReader(io.LimitReader(reader, 4096))
	value, err := buffered.ReadString('\n')
	if err != nil {
		if !errors.Is(err, io.EOF) {
			return "", fmt.Errorf("read credential package password: %w", err)
		}
	}
	password := strings.TrimRight(string(value), "\r\n")
	if password == "" {
		return "", errors.New("credential package password is empty")
	}
	return password, nil
}
