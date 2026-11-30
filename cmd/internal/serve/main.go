// Package serve provides the serve subcommand.
package serve

import (
	"context"
	"errors"
	"flag"
	"io"
	"os"
	"os/signal"

	"gopkg.d7z.net/waysplice/service"
)

// Run parses serve flags, validates the configuration and runs until cancellation.
func Run(ctx context.Context, args []string, diagnostics io.Writer) error {
	f := flag.NewFlagSet("waysplice serve", flag.ContinueOnError)
	f.SetOutput(diagnostics)
	path := f.String("c", "node.yml", "path to node YAML configuration")
	socket := f.String("socket", "", "enable management at an absolute Unix socket path")
	check := f.Bool("check", false, "validate credentials and configuration and exit")
	if err := f.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if f.NArg() != 0 {
		return errors.New("unexpected arguments to serve")
	}
	opts := service.Options{StateDir: os.Getenv("STATE_DIRECTORY"), SocketPath: *socket, Diagnostics: diagnostics}
	if *check {
		return service.Check(ctx, *path, opts)
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var signals chan os.Signal
	if reloadSignal != nil {
		signals = make(chan os.Signal, 1)
		signal.Notify(signals, reloadSignal)
		defer signal.Stop(signals)
	}
	svc, err := service.Start(ctx, *path, opts)
	if err != nil {
		return err
	}
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-signals:
				if _, err := svc.Reload(ctx); err != nil {
					return
				}
			}
		}
	}()
	return svc.Wait()
}
