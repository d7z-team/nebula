// Package admin provides the admin subcommand.
package admin

import (
	"context"
	"errors"
	"flag"
	"io"

	"gopkg.d7z.net/nebula/internal/admin"
)

// Run parses the signing workspace and local panel options.
func Run(ctx context.Context, args []string, diagnostics io.Writer) error {
	f := flag.NewFlagSet("nebula admin", flag.ContinueOnError)
	f.SetOutput(diagnostics)
	dir := f.String("dir", "", "private signing workspace (default: user config directory/nebula/admin)")
	addr := f.String("listen", "127.0.0.1:0", "panel loopback IP:port")
	if err := f.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if f.NArg() != 0 {
		return errors.New("unexpected arguments to admin")
	}
	return admin.Run(ctx, *dir, *addr, diagnostics)
}
