// Command nebula runs mesh nodes and manages offline credentials.
package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"runtime/debug"
	"syscall"

	"gopkg.d7z.net/nebula/cmd/internal/admin"
	pkicmd "gopkg.d7z.net/nebula/cmd/internal/pki"
	"gopkg.d7z.net/nebula/cmd/internal/serve"
	"gopkg.d7z.net/nebula/cmd/internal/status"
)

func main() {
	const usage = "usage: nebula {serve|status|admin|pki|version} [flags]"
	var err error
	args := os.Args[1:]
	switch {
	case len(args) == 0:
		err = errors.New(usage)
	case args[0] == "--help" || args[0] == "-h":
		fmt.Println(usage)
	case args[0] == "version":
		if len(args) != 1 {
			err = errors.New("usage: nebula version")
			break
		}
		version := "(devel)"
		if info, ok := debug.ReadBuildInfo(); ok {
			if info.Main.Version != "" {
				version = info.Main.Version
			}
			for _, setting := range info.Settings {
				if setting.Key == "vcs.revision" {
					version += " " + setting.Value
				}
				if setting.Key == "vcs.modified" && setting.Value == "true" {
					version += " (modified)"
				}
			}
		}
		fmt.Println("nebula", version)
	case args[0] == "status":
		err = status.Run(context.Background(), args[1:], os.Stdout, os.Stderr)
	case args[0] == "pki":
		err = pkicmd.Run(args[1:], os.Stdin, os.Stdout, os.Stderr)
	case args[0] == "serve" || args[0] == "admin":
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		if args[0] == "admin" {
			err = admin.Run(ctx, args[1:], os.Stderr)
		} else {
			err = serve.Run(ctx, args[1:], os.Stderr)
		}
		stop()
	default:
		err = fmt.Errorf("unknown command %q\n%s", args[0], usage)
	}
	if err != nil && !errors.Is(err, context.Canceled) {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
