package main

import (
	"fmt"
	"os"

	"github.com/hosting-panel/hosting-panel/pkg/sdk/addonrpc"
)

func main() {
	if err := addonrpc.RunMain(NewDockerAppsAddon()); err != nil {
		fmt.Fprintf(os.Stderr, "addon-docker-apps: %v\n", err)
		os.Exit(1)
	}
}
