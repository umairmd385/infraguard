// Command infraguard validates configuration and authorization and plans
// offline. This build performs no assessment and no network activity.
package main

import (
	"os"
	"os/signal"
	"syscall"

	"example.invalid/infraguard/internal/authz"
	"example.invalid/infraguard/internal/cli"
	"example.invalid/infraguard/internal/config"
	"example.invalid/infraguard/internal/platform"
)

func main() {
	// A closed pipe must surface as a write error (exit 1), not kill the process.
	signal.Ignore(syscall.SIGPIPE)
	os.Exit(cli.Run(os.Args[1:], os.Stdout, os.Stderr, cli.Env{
		LookupEnv: os.LookupEnv,
		System:    platform.Host(),
		Load:      config.Load,
		Clock:     authz.SystemClock(),
	}))
}
