// Package localapi provides the Unix management client and service diagnostics.
package localapi

import (
	"net/netip"
	"time"

	"gopkg.d7z.net/waysplice"
	"gopkg.d7z.net/waysplice/pki"
)

// Snapshot contains local node diagnostics.
type Snapshot struct {
	Renewals []RenewalStatus `json:"renewals,omitempty"`
	Revocations
	Node            waysplice.ControlStatus `json:"node"`
	Addresses       pki.Addresses           `json:"addresses"`
	DirectPaths     int                     `json:"direct_paths"`
	DirectNeighbors int                     `json:"direct_neighbors"`
	RelayPaths      int                     `json:"relay_paths"`
	Relay           waysplice.RelayStatus   `json:"relay"`
	Forwards        []ForwardStatus         `json:"forwards,omitempty"`
	Destination     *Destination            `json:"destination,omitempty"`
}

// ForwardStatus describes one bound listener, including its assigned port.
// Direction is "host_to_mesh" or "mesh_to_host".
type ForwardStatus struct {
	Direction string         `json:"direction"`
	Protocol  string         `json:"protocol"`
	Listen    netip.AddrPort `json:"listen"`
	Target    netip.AddrPort `json:"target"`
}

// Destination describes local observations for one address.
type Destination struct {
	IP           netip.Addr                `json:"ip"`
	Kind         string                    `json:"kind"`
	Route        *waysplice.ImportedRoute  `json:"route,omitempty"`
	Gateway      *waysplice.PeerID         `json:"gateway,omitempty"`
	Owner        *waysplice.PeerID         `json:"owner,omitempty"`
	PathPolicy   *PathPolicy               `json:"path_policy,omitempty"`
	Path         *waysplice.PathStatus     `json:"preferred_path,omitempty"`
	Observations []waysplice.IPObservation `json:"observations"`
}

// PathPolicy reports the configured mode and the effective mode for a known peer.
type PathPolicy struct {
	Configured string `json:"configured"`
	Effective  string `json:"effective,omitempty"`
}

// CRLStatus describes a subscription and its last accepted signed list.
type CRLStatus struct {
	Entries    int       `json:"entries"`
	Issuer     string    `json:"issuer"`
	URL        string    `json:"url"`
	State      string    `json:"state"`
	LastError  string    `json:"last_error,omitempty"`
	Number     string    `json:"number,omitempty"`
	Accepted   time.Time `json:"accepted,omitzero"`
	NextUpdate time.Time `json:"next_update,omitzero"`
	Pending    bool      `json:"pending"`
}

// Revocations summarizes the policies loaded by the running process.
type Revocations struct {
	DeniedPeers        int         `json:"denied_peers"`
	DeniedCertificates int         `json:"denied_certificates"`
	CRLs               []CRLStatus `json:"crls,omitempty"`
}

// RenewalStatus describes one configured leaf renewal.
type RenewalStatus struct {
	// State is scheduled, retrying, needs_review, or install_failed after the last attempt.
	State       string    `json:"state"`
	Role        string    `json:"role"`
	Pending     bool      `json:"pending"`
	NextAttempt time.Time `json:"next_attempt,omitzero"`
	LastError   string    `json:"last_error,omitempty"`
}

// Report is the result of one serialized management operation.
type Report struct {
	Renewals  []RenewalStatus `json:"renewals,omitempty"`
	Applied   []string        `json:"applied,omitempty"`
	Unchanged []string        `json:"unchanged,omitempty"`
	Failed    []string        `json:"failed,omitempty"`
	Restart   []string        `json:"restart_required,omitempty"`
	Started   int             `json:"crl_started,omitempty"`
	Inflight  int             `json:"crl_inflight,omitempty"`
	Revocations
}
