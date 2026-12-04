// Command infraguard validates InfraGuard configuration. This build performs
// no assessment and no network activity.
package main

import (
	"os"

	"example.invalid/infraguard/internal/cli"
	"example.invalid/infraguard/internal/config"
	"example.invalid/infraguard/internal/platform"
)

func main() {
	os.Exit(cli.Run(os.Args[1:], os.Stdout, os.Stderr, cli.Env{
		LookupEnv: os.LookupEnv,
		System:    platform.Host(),
		Load:      config.Load,
	}))
}
