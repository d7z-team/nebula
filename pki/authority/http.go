package authority

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"gopkg.d7z.net/nebula/internal/deploycfg"
	"gopkg.d7z.net/nebula/internal/pkihttp"
	"gopkg.d7z.net/nebula/pki"

	bolt "go.etcd.io/bbolt"
)

const maxManagementBody = 24 << 20

func writeJSON(w http.ResponseWriter, value any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(value)
}

func inspectCertificate(w http.ResponseWriter, r *http.Request) {
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxManagementBody))
	if err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	chain, err := pki.ParseCertificatesPEM(data)
	if err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	var result []map[string]any
	for _, c := range chain {
		id, err := pki.NewPeerID(c.PublicKey)
		if err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		scope, has, err := pki.CertificateScope(c)
		if err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		row := map[string]any{"Subject": c.Subject.String(), "Issuer": c.Issuer.String(), "PeerID": id, "Fingerprint": fmt.Sprintf("%x", sha256.Sum256(c.Raw)), "Serial": c.SerialNumber.String(), "From": c.NotBefore, "Until": c.NotAfter}
		if has {
			row["Scope"] = scope
		}
		if len(c.IPAddresses) > 0 {
			row["Addresses"] = c.IPAddresses
		}
		if len(c.PermittedIPRanges) > 0 {
			var ranges []string
			for _, ip := range c.PermittedIPRanges {
				ranges = append(ranges, ip.String())
			}
			row["Prefixes"] = ranges
		}
		result = append(result, row)
	}
	writeJSON(w, result)
}

func decodeJSON(w http.ResponseWriter, r *http.Request, limit int64, v any) error {
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, limit))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return err
	}
	if d.Decode(new(any)) != io.EOF {
		return errors.New("expected one JSON object")
	}
	return nil
}

func writeAPIError(w http.ResponseWriter, err error, status int) {
	var id lockedIssuer
	if errors.As(err, &id) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusLocked)
		writeJSON(w, struct{ Issuer string }{string(id)})
		return
	}
	http.Error(w, err.Error(), status)
}

// ManagementHandler exposes the trusted local administration API, including signing and unlock.
func (ws *Workspace) ManagementHandler() http.Handler {
	db, issuers := ws.db, ws.issuers
	mux := http.NewServeMux()
	download := func(w http.ResponseWriter, name, kind string, data []byte) {
		w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", name))
		w.Header().Set("Content-Type", kind)
		_, _ = w.Write(data)
	}
	update := func(w http.ResponseWriter, r *http.Request, input any, status int, apply func(*bolt.Tx) error) {
		err := decodeJSON(w, r, maxManagementBody, input)
		if err == nil {
			err = db.Update(apply)
		}
		if err != nil {
			writeAPIError(w, err, http.StatusBadRequest)
			return
		}
		w.WriteHeader(status)
	}
	mux.HandleFunc("GET /api/workspace", func(w http.ResponseWriter, _ *http.Request) {
		var view inventory
		if err := db.View(func(tx *bolt.Tx) error {
			return view.load(issuers(tx))
		}); err != nil {
			writeAPIError(w, err, http.StatusInternalServerError)
			return
		}
		writeJSON(w, view)
	})
	mux.HandleFunc("POST /api/workspace/resume-issuance", func(w http.ResponseWriter, r *http.Request) {
		update(w, r, &struct{}{}, http.StatusNoContent, func(tx *bolt.Tx) error { return issuers(tx).resumeIssuance() })
	})
	mux.HandleFunc("GET /api/members/{peer}", func(w http.ResponseWriter, r *http.Request) {
		var details memberDetails
		err := db.View(func(tx *bolt.Tx) error {
			m, e := read[member](tx, members, r.PathValue("peer"))
			if e != nil {
				return e
			}
			details, e = m.details(&issuerStore{tx: tx})
			return e
		})
		if err != nil {
			writeAPIError(w, err, http.StatusBadRequest)
			return
		}
		writeJSON(w, details)
	})
	mux.HandleFunc("GET /api/issuers/{id}/revoked", func(w http.ResponseWriter, r *http.Request) {
		var serials []string
		err := db.View(func(tx *bolt.Tx) error {
			a, e := (&issuerStore{tx: tx}).get(r.PathValue("id"))
			if e != nil {
				return e
			}
			for _, entry := range a.list.RevokedCertificateEntries {
				serials = append(serials, entry.SerialNumber.String())
			}
			return nil
		})
		if err != nil {
			writeAPIError(w, err, http.StatusBadRequest)
			return
		}
		writeJSON(w, serials)
	})
	mux.HandleFunc("POST /api/issuers", func(w http.ResponseWriter, r *http.Request) {
		var in authorityInput
		update(w, r, &in, http.StatusCreated, func(tx *bolt.Tx) error { return issuers(tx).addAuthority(in) })
	})
	mux.HandleFunc("POST /api/issuers/{id}/unlock", func(w http.ResponseWriter, r *http.Request) {
		var in struct{ Password string }
		err := decodeJSON(w, r, maxManagementBody, &in)
		if err == nil {
			err = ws.Unlock(r.PathValue("id"), in.Password)
		}
		if err != nil {
			writeAPIError(w, err, http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("GET /api/issuers/{id}/{file}", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		var a authority
		err := db.View(func(tx *bolt.Tx) error {
			var err error
			a, err = read[authority](tx, authorities, id)
			return err
		})
		if err != nil {
			writeAPIError(w, err, http.StatusNotFound)
			return
		}
		switch r.PathValue("file") {
		case "list.crl":
			download(w, id+".crl", "application/pkix-crl", a.CRL)
		case "ca.pem":
			download(w, id+".pem", "application/x-pem-file", certificatePEM(a.Cert))
		default:
			http.NotFound(w, r)
		}
	})
	mux.HandleFunc("POST /api/issuers/{id}/crl", func(w http.ResponseWriter, r *http.Request) {
		var in struct{ Serial, CRL string }
		update(w, r, &in, http.StatusNoContent, func(tx *bolt.Tx) error {
			if in.CRL != "" {
				id := r.PathValue("id")
				a, err := read[authority](tx, authorities, id)
				if err != nil {
					return err
				}
				return a.acceptCRL(tx, id, []byte(in.CRL))
			}
			_, err := issuers(tx).publishCRL(r.PathValue("id"), nil, in.Serial)
			return err
		})
	})
	issue := func(w http.ResponseWriter, r *http.Request) {
		var in memberInput
		var result *enrollment
		err := decodeJSON(w, r, maxManagementBody, &in)
		if err == nil {
			err = db.Update(func(tx *bolt.Tx) error {
				var err error
				kind := r.PathValue("kind")
				if kind == "" {
					kind = "pair"
					if in.IdentityOnly {
						kind = "identity"
					}
				} else if kind != "identity" && kind != "grant" && kind != "reissue" && kind != "readmit" {
					return errors.New("unknown certificate action")
				}
				result, err = issuers(tx).enroll(in, r.PathValue("peer"), kind)
				return err
			})
		}
		if err != nil {
			writeAPIError(w, err, http.StatusBadRequest)
			return
		}
		w.Header().Set("X-Nebula-Peer", result.peer)
		if len(result.archive) == 0 {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		download(w, "deployment.zip", "application/zip", result.archive)
	}
	mux.HandleFunc("POST /api/members", issue)
	mux.HandleFunc("POST /api/members/{peer}/{kind}", issue)
	mux.HandleFunc("GET /api/members/{peer}/grant.pem", func(w http.ResponseWriter, r *http.Request) {
		var data []byte
		err := db.View(func(tx *bolt.Tx) error {
			m, err := read[member](tx, members, r.PathValue("peer"))
			if err != nil {
				return err
			}
			store := issuerStore{tx: tx}
			grant, err := m.activeGrant(&store)
			if err != nil {
				return err
			}
			data = issuedChainPEM(grant.chain)
			return nil
		})
		if err != nil {
			writeAPIError(w, err, http.StatusBadRequest)
			return
		}
		download(w, "grant.pem", "application/x-pem-file", data)
	})
	mux.HandleFunc("GET /api/members/{peer}/bundle", func(w http.ResponseWriter, r *http.Request) {
		var archive []byte
		err := db.View(func(tx *bolt.Tx) error {
			m, e := read[member](tx, members, r.PathValue("peer"))
			if e != nil {
				return e
			}
			archive, e = bundle(&issuerStore{tx: tx}, m, nil)
			return e
		})
		if err != nil {
			writeAPIError(w, err, http.StatusBadRequest)
			return
		}
		download(w, "deployment.zip", "application/zip", archive)
	})
	mux.HandleFunc("PUT /api/issuers/{id}/renewal", func(w http.ResponseWriter, r *http.Request) {
		var in struct{ URL string }
		update(w, r, &in, 204, func(tx *bolt.Tx) error {
			if err := pkihttp.ValidateRenewalURL(in.URL); err != nil {
				return err
			}
			id := r.PathValue("id")
			a, err := read[authority](tx, authorities, id)
			if err != nil {
				return err
			}
			a.RenewalURL = in.URL
			return put(tx, authorities, id, a)
		})
	})
	mux.HandleFunc("PUT /api/members/{peer}/renewal/{role}", func(w http.ResponseWriter, r *http.Request) {
		var in renewalPermission
		update(w, r, &in, 204, func(tx *bolt.Tx) error {
			peer := r.PathValue("peer")
			role := r.PathValue("role")
			m, err := read[member](tx, members, peer)
			if err != nil {
				return err
			}
			if in.Enabled {
				if in.Until != nil && !in.Until.After(time.Now()) {
					return errors.New("renewal deadline must be in the future")
				}
				if m.IdentityArchived || pending(tx, "identity", peer) {
					return errors.New("identity is inactive")
				}
			} else {
				in.Until = nil
			}
			switch role {
			case pkihttp.Identity:
				m.IdentityRenewal = in
			case pkihttp.Grant:
				if in.Enabled && (len(m.Grant) == 0 || m.GrantArchived || pending(tx, "grant", peer)) {
					return errors.New("grant is inactive")
				}
				m.GrantRenewal = in
			default:
				return errors.New("unknown renewal role")
			}
			return put(tx, members, peer, m)
		})
	})
	mux.HandleFunc("PUT /api/issuers/{id}/source", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			URL, Via string
			SyncCRL  bool
		}
		update(w, r, &in, http.StatusNoContent, func(tx *bolt.Tx) error {
			if in.URL != "" {
				tx.OnCommit(ws.requestCRLRefresh)
			}
			return setCRLSource(tx, r.PathValue("id"), deploycfg.CRLSource{URL: in.URL, Via: in.Via}, in.SyncCRL)
		})
	})
	mux.HandleFunc("PUT /api/cluster/defaults", func(w http.ResponseWriter, r *http.Request) {
		var in struct{ StaticPeers []string }
		update(w, r, &in, http.StatusNoContent, func(tx *bolt.Tx) error {
			store := issuerStore{tx: tx}
			path, e := store.path("cluster", nil)
			if e != nil {
				return e
			}
			cluster, e := pki.ReadClusterCA(path.Chain[0])
			if e != nil {
				return e
			}
			peers, e := staticPeerURLs(cluster, in.StaticPeers)
			if e != nil {
				return e
			}
			a, e := store.get("cluster")
			if e != nil {
				return e
			}
			a.DefaultStaticPeers = peers
			return put(tx, authorities, "cluster", a.authority)
		})
	})
	mux.HandleFunc("PUT /api/members/{peer}/deployment", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Settings     deploycfg.Deployment
			ExtraIssuers []string
		}
		update(w, r, &in, http.StatusNoContent, func(tx *bolt.Tx) error {
			peer := r.PathValue("peer")
			m, e := read[member](tx, members, peer)
			if e != nil {
				return e
			}
			m.setDeployment(in.Settings, in.ExtraIssuers)
			if _, e = m.deploymentPlan(&issuerStore{tx: tx}, false); e != nil {
				return e
			}
			return put(tx, members, peer, m)
		})
	})
	mux.HandleFunc("PUT /api/alias/{kind}/{id}", func(w http.ResponseWriter, r *http.Request) {
		var in struct{ Name string }
		update(w, r, &in, http.StatusNoContent, func(tx *bolt.Tx) error {
			name := strings.TrimSpace(in.Name)
			if name == "" {
				return errors.New("display name required")
			}
			id := r.PathValue("id")
			switch r.PathValue("kind") {
			case "ca":
				a, e := read[authority](tx, authorities, id)
				if e != nil {
					return e
				}
				a.Alias = name
				return put(tx, authorities, id, a)
			case "identity", "grant":
				m, e := read[member](tx, members, id)
				if e != nil {
					return e
				}
				if pending(tx, "grant", id) || pending(tx, "identity", id) {
					return errors.New("withdrawal pending")
				}
				m.Name = name
				return put(tx, members, id, m)
			default:
				return errors.New("invalid role")
			}
		})
	})
	mux.HandleFunc("POST /api/decisions", func(w http.ResponseWriter, r *http.Request) {
		var d decision
		var result withdrawal
		err := decodeJSON(w, r, maxManagementBody, &d)
		if err == nil {
			run := db.View
			if d.Token != "" {
				run = db.Update
			}
			err = run(func(tx *bolt.Tx) error { var e error; result, e = issuers(tx).decide(d); return e })
		}
		result.Replacement = nil
		if errors.Is(err, errChanged) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(409)
			writeJSON(w, result)
			return
		}
		if err != nil {
			writeAPIError(w, err, 400)
			return
		}
		writeJSON(w, result)
	})
	historyFile := func(w http.ResponseWriter, r *http.Request) {
		var der []byte
		run := db.View
		if r.Method == "POST" {
			run = db.Update
		}
		err := run(func(tx *bolt.Tx) error {
			m, e := read[member](tx, members, r.PathValue("id"))
			if e != nil {
				return e
			}
			h, e := versions(m, r.PathValue("kind"))
			if e != nil {
				return e
			}
			for _, v := range h {
				if v.Serial == r.PathValue("serial") && v.Issuer == r.URL.Query().Get("issuer") {
					if r.Method == "POST" {
						_, err := issuers(tx).publishCRL(v.Issuer, nil, v.Serial)
						return err
					}
					der = v.DER
					return nil
				}
			}
			return errors.New("certificate version not found")
		})
		if err != nil {
			writeAPIError(w, err, 404)
			return
		}
		if r.Method == "POST" {
			w.WriteHeader(204)
			return
		}
		download(w, "certificate.pem", "application/x-pem-file", certificatePEM(der))
	}
	mux.HandleFunc("GET /api/history/{kind}/{id}/{serial}", historyFile)
	mux.HandleFunc("POST /api/history/{kind}/{id}/{serial}", historyFile)
	mux.HandleFunc("POST /api/inspect/cert", inspectCertificate)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if site := r.Header.Get("Sec-Fetch-Site"); site != "" && site != "same-origin" && site != "none" {
			http.Error(w, "unexpected browser origin", http.StatusForbidden)
			return
		}
		mux.ServeHTTP(w, r)
	})
}
