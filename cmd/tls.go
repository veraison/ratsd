// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0
package main

import (
	"crypto/tls"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"
)

const defaultReadHeaderTimeout = 10 * time.Second

// defaultServerHybridCurvePreferences returns the default TLS 1.3 key exchange
// curves for ratsd HTTPS servers: RFC 10024 post-quantum hybrid ML-KEM groups
// only (no classical-only groups).
func defaultServerHybridCurvePreferences() []tls.CurveID {
	return []tls.CurveID{
		tls.SecP384r1MLKEM1024,
		tls.X25519MLKEM768,
		tls.SecP256r1MLKEM768,
	}
}

// fallbackServerCurvePreferences returns RFC 10024 hybrid ML-KEM groups
// alongside CurveP384 classical fallback for legacy client compatibility.
// In Go 1.27+, crypto/tls prefers enabled hybrid groups over classical groups.
func fallbackServerCurvePreferences() []tls.CurveID {
	return []tls.CurveID{
		tls.SecP384r1MLKEM1024,
		tls.X25519MLKEM768,
		tls.SecP256r1MLKEM768,
		tls.CurveP384,
	}
}

// parseCurveID parses a TLS key exchange group name (Go crypto/tls or IANA
// NamedGroup style, case-insensitive) into a tls.CurveID.
func parseCurveID(name string) (tls.CurveID, error) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "secp384r1mlkem1024":
		return tls.SecP384r1MLKEM1024, nil
	case "x25519mlkem768":
		return tls.X25519MLKEM768, nil
	case "secp256r1mlkem768":
		return tls.SecP256r1MLKEM768, nil
	case "mlkem1024":
		return tls.MLKEM1024, nil
	case "curvep384", "secp384r1", "p-384", "p384":
		return tls.CurveP384, nil
	case "curvep521", "secp521r1", "p-521", "p521":
		return tls.CurveP521, nil
	case "curvep256", "secp256r1", "p-256", "p256":
		return tls.CurveP256, nil
	case "x25519":
		return tls.X25519, nil
	default:
		return 0, fmt.Errorf(
			"unsupported TLS curve %q (supported: SecP384r1MLKEM1024, X25519MLKEM768, "+
				"SecP256r1MLKEM768, MLKEM1024, CurveP384, CurveP521, CurveP256, X25519)",
			name,
		)
	}
}

// parseCurvePreferences parses a slice of TLS key exchange group names into
// deduplicated tls.CurveID values while preserving order. An empty input
// returns nil, nil.
func parseCurvePreferences(names []string) ([]tls.CurveID, error) {
	if len(names) == 0 {
		return nil, nil
	}

	curves := make([]tls.CurveID, 0, len(names))
	for _, name := range names {
		id, err := parseCurveID(name)
		if err != nil {
			return nil, err
		}
		if !slices.Contains(curves, id) {
			curves = append(curves, id)
		}
	}

	return curves, nil
}

func hasClassicalCurve(curves []tls.CurveID) bool {
	for _, c := range curves {
		switch c {
		case tls.CurveP256, tls.CurveP384, tls.CurveP521, tls.X25519:
			return true
		}
	}
	return false
}

// newServerTLSConfig builds the TLS configuration for ratsd HTTPS listeners.
// When curves is non-empty, it pins the server to that exact allowlist (with
// MinVersion TLS 1.3 unless allowClassicalFallback is true and at least one
// classical curve is included). When curves is empty, allowClassicalFallback
// == false requires TLS 1.3 with RFC 10024 hybrid ML-KEM groups only, and true
// adds CurveP384 and TLS 1.2 fallback.
func newServerTLSConfig(allowClassicalFallback bool, curves []tls.CurveID) *tls.Config {
	if len(curves) > 0 {
		prefs := append([]tls.CurveID(nil), curves...)
		minVersion := uint16(tls.VersionTLS13)
		if allowClassicalFallback && hasClassicalCurve(prefs) {
			minVersion = tls.VersionTLS12
		}
		return &tls.Config{
			MinVersion:       minVersion,
			CurvePreferences: prefs,
		}
	}

	if allowClassicalFallback {
		return &tls.Config{
			MinVersion:       tls.VersionTLS12,
			CurvePreferences: fallbackServerCurvePreferences(),
		}
	}

	return &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: defaultServerHybridCurvePreferences(),
	}
}

// newTLSServer constructs an *http.Server configured with ratsd's hybrid
// post-quantum TLS settings and optional curve allowlist override.
func newTLSServer(
	listenAddr string,
	handler http.Handler,
	allowClassicalFallback bool,
	curves []tls.CurveID,
) *http.Server {
	return &http.Server{
		Addr:              listenAddr,
		Handler:           handler,
		TLSConfig:         newServerTLSConfig(allowClassicalFallback, curves),
		ReadHeaderTimeout: defaultReadHeaderTimeout,
	}
}
