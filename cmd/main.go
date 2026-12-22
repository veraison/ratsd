// Copyright 2025-2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0
package main

import (
	"errors"
	"fmt"
	"net/http"

	"github.com/veraison/ratsd/api"
	"github.com/veraison/ratsd/auth"
	"github.com/veraison/ratsd/config"
	"github.com/veraison/ratsd/log"
	"github.com/veraison/ratsd/plugin"
)

var (
	DefaultListenAddr = "localhost:8895"
)

type cfg struct {
	ListenAddr                string   `mapstructure:"listen-addr" valid:"dialstring"`
	Protocol                  string   `mapstructure:"protocol" valid:"in(http|https)"`
	Cert                      string   `mapstructure:"cert" config:"zerodefault"`
	CertKey                   string   `mapstructure:"cert-key" config:"zerodefault"`
	TLSAllowClassicalFallback bool     `mapstructure:"tls-allow-classical-fallback" config:"zerodefault"`
	TLSCurvePreferences       []string `mapstructure:"tls-curve-preferences" config:"zerodefault"`
	PluginDir                 string   `mapstructure:"plugin-dir" config:"zerodefault"`
	ListOptions               string   `mapstructure:"list-options" valid:"in(all|selected)"`
	SecureLoader              bool     `mapstructure:"secure-loader" config:"zerodefault"`
}

func (o cfg) Validate() error {
	if o.Protocol == "https" && (o.Cert == "" || o.CertKey == "") {
		return errors.New(`both cert and cert-key must be specified when protocol is "https"`)
	}

	if _, err := parseCurvePreferences(o.TLSCurvePreferences); err != nil {
		return fmt.Errorf("could not parse tls-curve-preferences: %w", err)
	}

	return nil
}

func newRouter(server api.ServerInterface, authorizer auth.IAuthorizer) http.Handler {
	protected := api.HandlerWithOptions(server, api.StdHTTPServerOptions{
		Middlewares: []api.MiddlewareFunc{authorizer.GetMiddleware},
	})
	router := http.NewServeMux()
	router.HandleFunc("GET /.well-known/veraison/ratsd", server.RatsdDiscovery)
	router.Handle("/", protected)
	return router
}

func main() {
	config.CmdLine()

	v, err := config.ReadRawConfig(*config.File, false)
	if err != nil {
		log.Fatalf("Could not read config sources: %v", err)
	}

	cfg := cfg{
		ListenAddr: DefaultListenAddr,
		Protocol:   "https",
	}

	subs, err := config.GetSubs(v, "ratsd", "*logging", "*auth")
	if err != nil {
		log.Fatal(err)
	}

	classifiers := map[string]interface{}{"ratsd": "core"}
	if err := log.Init(subs["logging"], classifiers); err != nil {
		log.Fatalf("could not configure logging: %v", err)
	}

	authorizer, err := auth.NewAuthorizer(subs["auth"], log.Named("auth"))
	if err != nil {
		log.Fatalf("could not init authorizer: %v", err)
	}
	defer func() {
		err := authorizer.Close()
		if err != nil {
			log.Errorf("Could not close authorizer: %v", err)
		}
	}()

	log.Infow("Initializing ratsd core")

	loader := config.NewLoader(&cfg)
	if err = loader.LoadFromViper(subs["ratsd"]); err != nil {
		log.Fatalf("Could not load config: %v", err)
	}

	curvePreferences, err := parseCurvePreferences(cfg.TLSCurvePreferences)
	if err != nil {
		log.Fatalf("Could not parse tls-curve-preferences: %v", err)
	}

	// Load sub-attesters from the path specified in config.yaml
	pluginLoader, err := plugin.CreateGoPluginLoader(cfg.PluginDir, log.Named("plugin"))
	if err != nil {
		log.Fatalf("could not create the plugin loader: %v", err)
	}
	if cfg.SecureLoader {
		subs, err := config.GetSubs(v, "plugins")
		if err != nil {
			log.Fatalf("failed to enable secure loader: %v", err)
		}
		if err := pluginLoader.SetChecksum(subs["plugins"]); err != nil {
			log.Fatalf("secure loader failed to set plugin checksum: %v", err)
		}
	}

	pluginManager, err := plugin.CreateGoPluginManagerWithLoader(
		pluginLoader, log.Named("plugin"))

	if err != nil {
		log.Fatalf("could not create the plugin manager: %v", err)
	}

	log.Info("Loaded sub-attesters:", pluginManager.GetPluginList())

	svr := api.NewServer(log.Named("api"), pluginManager, cfg.ListOptions)
	router := newRouter(svr, authorizer)

	if cfg.Protocol == "https" {
		s := newTLSServer(cfg.ListenAddr, router, cfg.TLSAllowClassicalFallback, curvePreferences)
		log.Infow("initializing ratsd HTTPS service", "address", cfg.ListenAddr)
		log.Fatal(s.ListenAndServeTLS(cfg.Cert, cfg.CertKey))
	} else {
		s := &http.Server{
			Handler:           router,
			Addr:              cfg.ListenAddr,
			ReadHeaderTimeout: defaultReadHeaderTimeout,
		}
		log.Infow("initializing ratsd HTTP service", "address", cfg.ListenAddr)
		log.Fatal(s.ListenAndServe())
	}
}
