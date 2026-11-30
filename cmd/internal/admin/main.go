// Package admin provides the admin subcommand.
package admin

import (
	"context"
	"errors"
	"flag"
	"io"
	"strings"

	"gopkg.d7z.net/waysplice/internal/admin"
)

// Run parses the signing workspace and local panel options.
func Run(ctx context.Context, args []string, diagnostics io.Writer) error {
	f := flag.NewFlagSet("waysplice admin", flag.ContinueOnError)
	f.SetOutput(diagnostics)
	var opts admin.Options
	f.StringVar(&opts.Dir, "dir", "", "private signing workspace (default: user config directory/waysplice/admin)")
	f.StringVar(&opts.Listen, "listen", "127.0.0.1:0", "panel loopback IP:port, or off to run only the issuer")
	f.StringVar(&opts.IssuerListen, "issuer-listen", "", "optional node-facing HTTP(S) listener")
	f.StringVar(&opts.TLSCert, "issuer-tls-cert", "", "issuer HTTPS certificate file")
	f.StringVar(&opts.TLSKey, "issuer-tls-key", "", "issuer HTTPS key file")
	f.Func("unlock-file", "unlock CA at startup using issuer=passphrase-file (repeatable)", func(arg string) error {
		id, path, ok := strings.Cut(arg, "=")
		if !ok || id == "" || path == "" {
			return errors.New("expected issuer=passphrase-file")
		}
		if opts.UnlockFiles == nil {
			opts.UnlockFiles = make(map[string]string)
		}
		if _, exists := opts.UnlockFiles[id]; exists {
			return errors.New("duplicate issuer")
		}
		opts.UnlockFiles[id] = path
		return nil
	})
	if err := f.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if f.NArg() != 0 {
		return errors.New("unexpected arguments to admin")
	}
	return admin.Run(ctx, opts, diagnostics)
}
