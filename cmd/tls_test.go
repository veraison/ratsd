// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/spf13/viper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/veraison/ratsd/config"
)

func generateTestServerCert(t *testing.T) (tlsCert tls.Certificate, pool *x509.CertPool) {
	t.Helper()

	priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)

	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		IsCA:                  true,
		BasicConstraintsValid: true,
	}

	derBytes, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	require.NoError(t, err)

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: derBytes})
	keyBytes, err := x509.MarshalECPrivateKey(priv)
	require.NoError(t, err)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyBytes})

	tlsCert, err = tls.X509KeyPair(certPEM, keyPEM)
	require.NoError(t, err)

	pool = x509.NewCertPool()
	require.True(t, pool.AppendCertsFromPEM(certPEM))

	return tlsCert, pool
}

func TestDefaultServerHybridCurvePreferences(t *testing.T) {
	prefs := defaultServerHybridCurvePreferences()
	assert.Equal(t, []tls.CurveID{
		tls.SecP384r1MLKEM1024,
		tls.X25519MLKEM768,
		tls.SecP256r1MLKEM768,
	}, prefs)

	// Verify callers receive a fresh slice and cannot mutate defaults.
	prefs[0] = tls.CurveP256
	assert.Equal(t, tls.SecP384r1MLKEM1024, defaultServerHybridCurvePreferences()[0])

	fallbackPrefs := fallbackServerCurvePreferences()
	assert.Equal(t, []tls.CurveID{
		tls.SecP384r1MLKEM1024,
		tls.X25519MLKEM768,
		tls.SecP256r1MLKEM768,
		tls.CurveP384,
	}, fallbackPrefs)
}

func TestNewTLSServer_DefaultEnforcesHybridTLS13(t *testing.T) {
	cert, pool := generateTestServerCert(t)

	httpSrv := newTLSServer("127.0.0.1:0", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}), false, nil)
	httpSrv.TLSConfig.Certificates = []tls.Certificate{cert}

	ts := httptest.NewUnstartedServer(httpSrv.Handler)
	ts.TLS = httpSrv.TLSConfig
	ts.StartTLS()
	defer ts.Close()

	// General hybrid client negotiates RFC 10024 hybrid key exchange.
	hybridClient := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				RootCAs:          pool,
				MinVersion:       tls.VersionTLS12,
				CurvePreferences: fallbackServerCurvePreferences(),
			},
		},
	}
	resp, err := hybridClient.Get(ts.URL)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	require.NotNil(t, resp.TLS)
	assert.Equal(t, uint16(tls.VersionTLS13), resp.TLS.Version)
	assert.Equal(t, tls.X25519MLKEM768, resp.TLS.CurveID)

	// SecP384r1MLKEM1024-only client negotiates SecP384r1MLKEM1024.
	p384HybridClient := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				RootCAs:          pool,
				MinVersion:       tls.VersionTLS13,
				CurvePreferences: []tls.CurveID{tls.SecP384r1MLKEM1024},
			},
		},
	}
	resp2, err := p384HybridClient.Get(ts.URL)
	require.NoError(t, err)
	defer func() { _ = resp2.Body.Close() }()
	require.NotNil(t, resp2.TLS)
	assert.Equal(t, uint16(tls.VersionTLS13), resp2.TLS.Version)
	assert.Equal(t, tls.SecP384r1MLKEM1024, resp2.TLS.CurveID)

	// Classical-only TLS 1.3 client is rejected by the default hybrid-only server.
	classicalTLS13Client := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				RootCAs:          pool,
				MinVersion:       tls.VersionTLS13,
				CurvePreferences: []tls.CurveID{tls.CurveP384, tls.X25519},
			},
		},
	}
	_, err = classicalTLS13Client.Get(ts.URL)
	require.Error(t, err)

	// Legacy TLS 1.2 client is rejected by the default hybrid-only server.
	tls12Client := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{ // nolint: gosec
				RootCAs:          pool,
				MinVersion:       tls.VersionTLS12,
				MaxVersion:       tls.VersionTLS12,
				CurvePreferences: []tls.CurveID{tls.CurveP384},
			},
		},
	}
	_, err = tls12Client.Get(ts.URL)
	require.Error(t, err)
}

func TestNewTLSServer_AllowClassicalFallback(t *testing.T) {
	cert, pool := generateTestServerCert(t)

	httpSrv := newTLSServer("127.0.0.1:0", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}), true, nil)
	httpSrv.TLSConfig.Certificates = []tls.Certificate{cert}

	ts := httptest.NewUnstartedServer(httpSrv.Handler)
	ts.TLS = httpSrv.TLSConfig
	ts.StartTLS()
	defer ts.Close()

	// Hybrid client still negotiates hybrid rather than downgrading.
	hybridClient := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				RootCAs:          pool,
				MinVersion:       tls.VersionTLS12,
				CurvePreferences: fallbackServerCurvePreferences(),
			},
		},
	}
	resp, err := hybridClient.Get(ts.URL)
	require.NoError(t, err)
	_ = resp.Body.Close()
	require.NotNil(t, resp.TLS)
	assert.Equal(t, tls.X25519MLKEM768, resp.TLS.CurveID)

	// Classical client succeeds when opt-in fallback is enabled.
	classicalClient := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				RootCAs:          pool,
				MinVersion:       tls.VersionTLS13,
				CurvePreferences: []tls.CurveID{tls.CurveP384},
			},
		},
	}
	resp, err = classicalClient.Get(ts.URL)
	require.NoError(t, err)
	_ = resp.Body.Close()
	require.NotNil(t, resp.TLS)
	assert.Equal(t, tls.CurveP384, resp.TLS.CurveID)
}

func TestParseCurvePreferences(t *testing.T) {
	curves, err := parseCurvePreferences(nil)
	require.NoError(t, err)
	assert.Nil(t, curves)

	curves, err = parseCurvePreferences([]string{
		"SecP384r1MLKEM1024",
		"secp384r1",
		"P-384",
		"MLKEM1024",
		"X25519MLKEM768",
		"SecP256r1MLKEM768",
		"P-521",
		"P-256",
		"X25519",
	})
	require.NoError(t, err)
	assert.Equal(t, []tls.CurveID{
		tls.SecP384r1MLKEM1024,
		tls.CurveP384,
		tls.MLKEM1024,
		tls.X25519MLKEM768,
		tls.SecP256r1MLKEM768,
		tls.CurveP521,
		tls.CurveP256,
		tls.X25519,
	}, curves)

	_, err = parseCurvePreferences([]string{"SecP384r1MLKEM1024", "invalid-curve"})
	require.ErrorContains(t, err, "unsupported TLS curve")
}

func TestNewTLSServer_CustomCurvePreferences_CNSA20(t *testing.T) {
	cert, pool := generateTestServerCert(t)

	httpSrv := newTLSServer("127.0.0.1:0", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}), false, []tls.CurveID{tls.SecP384r1MLKEM1024})
	httpSrv.TLSConfig.Certificates = []tls.Certificate{cert}

	ts := httptest.NewUnstartedServer(httpSrv.Handler)
	ts.TLS = httpSrv.TLSConfig
	ts.StartTLS()
	defer ts.Close()

	// Multi-hybrid client negotiates SecP384r1MLKEM1024 instead of X25519MLKEM768.
	multiHybridClient := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				RootCAs:          pool,
				MinVersion:       tls.VersionTLS12,
				CurvePreferences: fallbackServerCurvePreferences(),
			},
		},
	}
	resp, err := multiHybridClient.Get(ts.URL)
	require.NoError(t, err)
	_ = resp.Body.Close()
	require.NotNil(t, resp.TLS)
	assert.Equal(t, uint16(tls.VersionTLS13), resp.TLS.Version)
	assert.Equal(t, tls.SecP384r1MLKEM1024, resp.TLS.CurveID)

	// X25519MLKEM768-only client is rejected by the CNSA 2.0-pinned server.
	x25519HybridClient := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				RootCAs:          pool,
				MinVersion:       tls.VersionTLS13,
				CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
			},
		},
	}
	_, err = x25519HybridClient.Get(ts.URL)
	require.Error(t, err)
}

func TestNewServerTLSConfig_CustomCurveMinVersion(t *testing.T) {
	pqOnly := newServerTLSConfig(true, []tls.CurveID{tls.MLKEM1024})
	assert.Equal(t, uint16(tls.VersionTLS13), pqOnly.MinVersion)
	assert.Equal(t, []tls.CurveID{tls.MLKEM1024}, pqOnly.CurvePreferences)

	cnsaTLS13 := newServerTLSConfig(false, []tls.CurveID{tls.SecP384r1MLKEM1024, tls.CurveP384})
	assert.Equal(t, uint16(tls.VersionTLS13), cnsaTLS13.MinVersion)

	cnsaFallback := newServerTLSConfig(true, []tls.CurveID{tls.SecP384r1MLKEM1024, tls.CurveP384})
	assert.Equal(t, uint16(tls.VersionTLS12), cnsaFallback.MinVersion)
}

func TestConfig_TLSAllowClassicalFallback(t *testing.T) {
	base := func() *viper.Viper {
		v := viper.New()
		v.Set("protocol", "http")
		v.Set("list-options", "all")
		return v
	}

	cDefault := cfg{ListenAddr: DefaultListenAddr, Protocol: "https"}
	require.NoError(t, config.NewLoader(&cDefault).LoadFromViper(base()))
	assert.False(t, cDefault.TLSAllowClassicalFallback)
	assert.Empty(t, cDefault.TLSCurvePreferences)

	vFallback := base()
	vFallback.Set("tls-allow-classical-fallback", true)
	cFallback := cfg{ListenAddr: DefaultListenAddr, Protocol: "https"}
	require.NoError(t, config.NewLoader(&cFallback).LoadFromViper(vFallback))
	assert.True(t, cFallback.TLSAllowClassicalFallback)

	vCNSA := base()
	vCNSA.Set("tls-curve-preferences", []string{"SecP384r1MLKEM1024", "CurveP384"})
	cCNSA := cfg{ListenAddr: DefaultListenAddr, Protocol: "https"}
	require.NoError(t, config.NewLoader(&cCNSA).LoadFromViper(vCNSA))
	assert.Equal(t, []string{"SecP384r1MLKEM1024", "CurveP384"}, cCNSA.TLSCurvePreferences)

	vInvalid := base()
	vInvalid.Set("tls-curve-preferences", []string{"not-a-curve"})
	cInvalid := cfg{ListenAddr: DefaultListenAddr, Protocol: "https"}
	require.ErrorContains(t, config.NewLoader(&cInvalid).LoadFromViper(vInvalid), "could not parse tls-curve-preferences")
}
