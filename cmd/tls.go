// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0
package main

import (
	"crypto/tls"
	"net/http"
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
// alongside classical ECDHE fallback groups for legacy client compatibility.
// In Go 1.27+, crypto/tls prefers enabled hybrid groups over classical groups.
func fallbackServerCurvePreferences() []tls.CurveID {
	return []tls.CurveID{
		tls.SecP384r1MLKEM1024,
		tls.X25519MLKEM768,
		tls.SecP256r1MLKEM768,
		tls.CurveP384,
	}
}

// newServerTLSConfig builds the TLS configuration for ratsd HTTPS listeners.
// By default (allowClassicalFallback == false), ratsd requires TLS 1.3 with
// RFC 10024 hybrid post-quantum key exchange. Setting allowClassicalFallback
// to true enables classical ECDHE and TLS 1.2 fallback while still preferring
// hybrid key exchange.
func newServerTLSConfig(allowClassicalFallback bool) *tls.Config {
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

// newTLSServer constructs an *http.Server configured with ratsd's default
// hybrid post-quantum TLS settings.
func newTLSServer(
	listenAddr string,
	handler http.Handler,
	allowClassicalFallback bool,
) *http.Server {
	return &http.Server{
		Addr:              listenAddr,
		Handler:           handler,
		TLSConfig:         newServerTLSConfig(allowClassicalFallback),
		ReadHeaderTimeout: defaultReadHeaderTimeout,
	}
}
