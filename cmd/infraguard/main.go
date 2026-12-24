// Command infraguard validates configuration and authorization, plans offline
// and runs an audit under supervision. This build implements no checks, so it
// sends nothing.
package main

import (
	"os"
	"os/signal"
	"syscall"

	"github.com/umairmd385/infraguard/internal/authz"
	"github.com/umairmd385/infraguard/internal/cli"
	"github.com/umairmd385/infraguard/internal/platform"
	"github.com/umairmd385/infraguard/internal/sandbox"
)

func main() {
	if handled, code := sandbox.EnterInit(os.Args); handled {
		os.Exit(code)
	}
	// A closed pipe must surface as a write error (exit 1), not kill the process.
	signal.Ignore(syscall.SIGPIPE)
	os.Exit(cli.Run(os.Args[1:], os.Stdout, os.Stderr, cli.Env{
		LookupEnv: os.LookupEnv,
		System:    platform.Host(),
		Open:      authz.Open,
		Clock:     authz.SystemClock(),
		Signals: func() (<-chan os.Signal, func()) {
			c := make(chan os.Signal, 2)
			signal.Notify(c, os.Interrupt, syscall.SIGTERM)
			return c, func() { signal.Stop(c) }
		},
		ScanSignals: func() (<-chan os.Signal, func()) {
			stop := []os.Signal{os.Interrupt, syscall.SIGTERM}
			// nohup asks for hang-ups to be ignored; Notify would undo that.
			if !signal.Ignored(syscall.SIGHUP) {
				stop = append(stop, syscall.SIGHUP)
			}
			c := make(chan os.Signal, 2)
			signal.Notify(c, stop...)
			return c, func() { signal.Stop(c) }
		},
		Environ:    os.Environ,
		Exit:       os.Exit,
		Hostname:   os.Hostname,
		Executable: os.Executable,
		Getwd:      os.Getwd,
		HasDocker: func() bool {
			_, err := os.Stat("/var/run/docker.sock")
			return err == nil
		},
	}))
}
