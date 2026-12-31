package main

import (
	"fmt"
	"os"

	"github.com/hosting-panel/hosting-panel/pkg/sdk/addonrpc"
)

func main() {
	if err := addonrpc.RunMain(NewAppToolkitAddon()); err != nil {
		fmt.Fprintf(os.Stderr, "addon-app-toolkit: %v\n", err)
		os.Exit(1)
	}
}
