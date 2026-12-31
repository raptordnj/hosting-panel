package main

import (
	"fmt"
	"os"

	"github.com/hosting-panel/hosting-panel/pkg/sdk/addonrpc"
)

func main() {
	if err := addonrpc.RunMain(NewDockerComposeAddon()); err != nil {
		fmt.Fprintf(os.Stderr, "addon-docker-compose: %v\n", err)
		os.Exit(1)
	}
}
