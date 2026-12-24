// Command shadowbench-connectors runs the production platform-export
// connectors against an inert, materialized case directory.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"

	"github.com/ai-asset-discovery/connectors"
)

func main() {
	surface := flag.String("surface", "", "identity|gateway|lowcode|saas|cloud|code|network")
	input := flag.String("input", "", "materialized case inputs")
	output := flag.String("output", "", "JSON result path")
	flag.Parse()
	if *surface == "" || *input == "" {
		fail("surface and input are required")
	}
	result, err := connectors.Scan(*surface, *input)
	if err != nil {
		fail(err.Error())
	}
	encoded, err := json.MarshalIndent(result, "", "  ")
	if err != nil {
		fail(err.Error())
	}
	if *output != "" {
		if err := os.WriteFile(*output, encoded, 0o600); err != nil {
			fail(err.Error())
		}
		return
	}
	fmt.Println(string(encoded))
}

func fail(message string) {
	fmt.Fprintln(os.Stderr, message)
	os.Exit(1)
}
