package authority

import (
	"cmp"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"gopkg.d7z.net/waysplice/internal/deploycfg"
	"gopkg.d7z.net/waysplice/internal/pkihttp"
	"gopkg.d7z.net/waysplice/pki"

	bolt "go.etcd.io/bbolt"
)

const maxManagementBody = 24 << 20

func writeJSON(w http.ResponseWriter, value any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(value)
}

func writeCRL(w http.ResponseWriter, der []byte, filename string) {
	if len(der) > pki.MaxCRLBytes {
		http.Error(w, pki.ErrCRLTooLarge.Error(), http.StatusInternalServerError)
		return
	}
	if filename != "" {
		w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", filename))
	}
	w.Header().Set("Content-Type", "application/pkix-crl")
	_, _ = w.Write(der)
}

type revokedSerialsPage struct {
	Serials []string
	Pages   int
}

func writeRevokedSerials(w http.ResponseWriter, r *http.Request, der []byte) {
	const pageSize = 100
	query := r.URL.Query()
	page, err := strconv.Atoi(cmp.Or(query.Get("page"), "1"))
	if err != nil || page < 1 {
		http.Error(w, "expected a positive page number", http.StatusBadRequest)
		return
	}
	var serial *big.Int
	if input := query.Get("serial"); input != "" {
		serial, err = parseCertificateSerial(input)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
	}
	list, err := x509.ParseRevocationList(der)
	if err != nil {
		writeAPIError(w, err, http.StatusInternalServerError)
		return
	}
	result := revokedSerialsPage{Serials: []string{}}
	entries := list.RevokedCertificateEntries
	result.Pages = (len(entries) + pageSize - 1) / pageSize
	if serial != nil {
		for _, entry := range entries {
			if serial.Cmp(entry.SerialNumber) == 0 {
				result.Serials = append(result.Serials, serial.String())
				break
			}
		}
	} else if page <= result.Pages {
		start := (page - 1) * pageSize
		for _, entry := range entries[start:min(start+pageSize, len(entries))] {
			result.Serials = append(result.Serials, entry.SerialNumber.String())
		}
	}
	writeJSON(w, result)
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

// ManagementHandler authenticates local management requests with the hex encoding
// of a random 32-byte token. A zero token denies all requests. issuerAddress is
// the address of the separately mounted node-facing listener, if any.
func (ws *Workspace) ManagementHandler(token [32]byte, issuerAddress string) http.Handler {
	expected := []byte("Bearer " + hex.EncodeToString(token[:]))
	db, issuers := ws.db, ws.issuers
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/listener", func(w http.ResponseWriter, _ *http.Request) { writeJSON(w, issuerAddress) })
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
	viewMember := func(r *http.Request, view func(*issuerStore, memberRecord) error) error {
		return db.View(func(tx *bolt.Tx) error {
			m, err := readMember(tx, r.PathValue("peer"), r.URL.Query().Get("cluster"))
			if err != nil {
				return err
			}
			return view(issuers(tx), m)
		})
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
	mux.HandleFunc("GET /api/members/{peer}", func(w http.ResponseWriter, r *http.Request) {
		var details memberDetails
		err := viewMember(r, func(store *issuerStore, m memberRecord) error {
			var err error
			details, err = m.details(store)
			return err
		})
		if err != nil {
			writeAPIError(w, err, http.StatusBadRequest)
			return
		}
		writeJSON(w, details)
	})
	mux.HandleFunc("POST /api/issuers", func(w http.ResponseWriter, r *http.Request) {
		var in authorityInput
		update(w, r, &in, http.StatusCreated, func(tx *bolt.Tx) error { tx.OnCommit(ws.requestCRLRefresh); return issuers(tx).addAuthority(in) })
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
		case "revoked":
			writeRevokedSerials(w, r, a.CRL)
		case "list.crl":
			writeCRL(w, a.CRL, id+".crl")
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
				result, err = issuers(tx).enroll(in, r.PathValue("peer"), r.URL.Query().Get("cluster"), kind)
				return err
			})
		}
		if err != nil {
			writeAPIError(w, err, http.StatusBadRequest)
			return
		}
		w.Header().Set("X-Waysplice-Peer", result.peer)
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
		err := viewMember(r, func(store *issuerStore, m memberRecord) error {
			grant, err := m.activeGrant(store)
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
		err := viewMember(r, func(store *issuerStore, m memberRecord) error {
			var err error
			archive, err = bundle(store, m, nil)
			return err
		})
		if err != nil {
			writeAPIError(w, err, http.StatusBadRequest)
			return
		}
		download(w, "deployment.zip", "application/zip", archive)
	})
	mux.HandleFunc("PUT /api/workspace/service", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			URL     string
			Offline bool
		}
		update(w, r, &in, http.StatusNoContent, func(tx *bolt.Tx) error {
			if err := pkihttp.ValidateServiceURL(in.URL); err != nil {
				return err
			}
			if in.Offline && in.URL != "" {
				return errors.New("offline deployments require an empty service URL")
			}
			b := tx.Bucket([]byte(settings))
			if in.Offline {
				if err := b.Put([]byte("offline"), []byte{1}); err != nil {
					return err
				}
			} else if err := b.Delete([]byte("offline")); err != nil {
				return err
			}
			tx.OnCommit(ws.requestCRLRefresh)
			return b.Put([]byte("serviceURL"), []byte(in.URL))
		})
	})
	mux.HandleFunc("PUT /api/issuers/{id}/service", func(w http.ResponseWriter, r *http.Request) {
		var in struct{ URL string }
		update(w, r, &in, 204, func(tx *bolt.Tx) error {
			if err := pkihttp.ValidateServiceURL(in.URL); err != nil {
				return err
			}
			id := r.PathValue("id")
			a, err := read[authority](tx, authorities, id)
			if err != nil {
				return err
			}
			if tx.Bucket([]byte(signers)).Get([]byte(id)) != nil {
				return errors.New("local issuers use the workspace certificate service")
			}
			tx.OnCommit(ws.requestCRLRefresh)
			a.ExternalService = in.URL
			return put(tx, authorities, id, a)
		})
	})
	mux.HandleFunc("PUT /api/members/{peer}/renewal/{role}", func(w http.ResponseWriter, r *http.Request) {
		var in renewalPermission
		update(w, r, &in, 204, func(tx *bolt.Tx) error {
			peer := r.PathValue("peer")
			role := r.PathValue("role")
			m, err := readMember(tx, peer, r.URL.Query().Get("cluster"))
			if err != nil {
				return err
			}
			if (role == "grant") != (m.cluster != "") {
				return errors.New("only a grant requires a cluster")
			}
			if err := m.setRenewal(issuers(tx), role, peer, in, false); err != nil {
				return err
			}
			if role == "identity" {
				return put(tx, identities, peer, m.nodeIdentity)
			}
			return m.saveMembership(tx, peer)
		})
	})
	mux.HandleFunc("PUT /api/cluster/{cluster}/defaults", func(w http.ResponseWriter, r *http.Request) {
		var in struct{ StaticPeers, AdditionalIssuers []string }
		update(w, r, &in, http.StatusNoContent, func(tx *bolt.Tx) error {
			store := issuerStore{tx: tx}
			id := r.PathValue("cluster")
			path, e := store.path(id, nil)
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
			a, e := store.get(id)
			if e != nil {
				return e
			}
			for _, siteID := range in.AdditionalIssuers {
				clusterID, err := store.clusterOf(siteID)
				if err != nil {
					return err
				}
				if clusterID != id || siteID == id {
					return errors.New("select an active site CA in this cluster")
				}
				if _, err := store.path(siteID, nil); err != nil {
					return err
				}
			}
			slices.Sort(in.AdditionalIssuers)
			a.AdditionalIssuers = slices.Compact(in.AdditionalIssuers)
			a.DefaultStaticPeers = peers
			return put(tx, authorities, id, a.authority)
		})
	})
	mux.HandleFunc("PUT /api/members/{peer}/deployment", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Settings deploycfg.Deployment
		}
		update(w, r, &in, http.StatusNoContent, func(tx *bolt.Tx) error {
			peer := r.PathValue("peer")
			m, e := readMember(tx, peer, r.URL.Query().Get("cluster"))
			if e != nil {
				return e
			}
			m.setDeployment(in.Settings)
			if _, e = m.deploymentPlan(&issuerStore{tx: tx}); e != nil {
				return e
			}
			return m.saveMembership(tx, peer)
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
				m, e := readMember(tx, id, r.URL.Query().Get("cluster"))
				if e != nil {
					return e
				}
				role := r.PathValue("kind")
				if (role == "grant") != (m.cluster != "") {
					return errors.New("only a grant requires a cluster")
				}
				if pending(tx, "identity", id) || m.cluster != "" && pending(tx, "grant", membershipKey(id, m.cluster)) {
					return errors.New("withdrawal pending")
				}
				if role == "identity" {
					m.Name = name
					return put(tx, identities, id, m.nodeIdentity)
				}
				m.Alias = name
				return m.saveMembership(tx, id)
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
			m, e := readMember(tx, r.PathValue("id"), r.URL.Query().Get("cluster"))
			if e != nil {
				return e
			}
			role := r.PathValue("kind")
			if (role == "grant") != (m.cluster != "") {
				return errors.New("only grant history selects a cluster")
			}
			h, e := leafVersions(m, role)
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
		if token == ([32]byte{}) || subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), expected) != 1 {
			w.Header().Set("WWW-Authenticate", "Bearer")
			http.Error(w, "administrator token required", http.StatusUnauthorized)
			return
		}
		if site := r.Header.Get("Sec-Fetch-Site"); site != "" && site != "same-origin" && site != "none" {
			http.Error(w, "unexpected browser origin", http.StatusForbidden)
			return
		}
		mux.ServeHTTP(w, r)
	})
}
