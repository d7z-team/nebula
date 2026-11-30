// Command waysplice runs mesh nodes and manages offline credentials.
package main

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"runtime/debug"
	"syscall"

	"gopkg.d7z.net/waysplice/cmd/internal/admin"
	pkicmd "gopkg.d7z.net/waysplice/cmd/internal/pki"
	"gopkg.d7z.net/waysplice/cmd/internal/serve"
	"gopkg.d7z.net/waysplice/cmd/internal/status"
)

var buildVersion string

func main() {
	const usage = "usage: waysplice {serve|status|admin|pki|version} [flags]"
	if len(os.Args) == 1 {
		fmt.Fprintln(os.Stderr, usage)
		os.Exit(1)
	}
	command, args := os.Args[1], os.Args[2:]
	var err error
	switch command {
	case "--help", "-h":
		fmt.Println(usage)
	case "version":
		if len(args) != 0 {
			err = errors.New("usage: waysplice version")
			break
		}
		info, ok := debug.ReadBuildInfo()
		if !ok {
			info = &debug.BuildInfo{}
		}
		version := cmp.Or(buildVersion, info.Main.Version, "(devel)")
		for _, setting := range info.Settings {
			switch setting.Key {
			case "vcs.revision":
				version += " " + setting.Value
			case "vcs.modified":
				if setting.Value == "true" {
					version += " (modified)"
				}
			}
		}
		fmt.Println("waysplice", version)
	case "status":
		err = status.Run(context.Background(), args, os.Stdout, os.Stderr)
	case "pki":
		err = pkicmd.Run(args, os.Stdin, os.Stdout, os.Stderr)
	case "serve", "admin":
		run := serve.Run
		if command == "admin" {
			run = admin.Run
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		err = run(ctx, args, os.Stderr)
		stop()
	default:
		err = fmt.Errorf("unknown command %q\n%s", command, usage)
	}
	if err != nil && !errors.Is(err, context.Canceled) {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
