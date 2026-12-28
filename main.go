// 2BNet tunnels all traffic of a Windows or macOS computer through an SSH server.
package main

import (
	"fmt"
	"os"
	"path/filepath"
)

var version = "dev"

func main() {
	var err error
	switch {
	case len(os.Args) == 3 && os.Args[1] == "--helper":
		err = runHelper(os.Args[2])
	case len(os.Args) == 2 && os.Args[1] == "--version":
		fmt.Println(version)
	case len(os.Args) == 2 && os.Args[1] == "--unblock":
		// Last resort from an administrator terminal if the UI cannot start.
		systemDNSRestore()
		if err = killSwitchOff(); err == nil {
			err = markLocked(false)
		}
	default:
		err = runApp()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		if d, derr := configDir(); derr == nil {
			os.WriteFile(filepath.Join(d, "last-error.txt"), []byte(err.Error()+"\n"), 0o600)
		}
		os.Exit(1)
	}
}
