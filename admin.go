package main

import (
	"crypto/tls"
	"fmt"
	"log/slog"
	"sync"
)

// AdminConfig is the HTTP endpoint for /healthz, /readyz and /metrics.
type AdminConfig struct {
	// Listen is a TCP address, e.g. "127.0.0.1:9090".
	Listen string `json:"listen"`
	// TLS makes Listen serve HTTPS.
	TLS TLSConfig `json:"tls"`

	// Left from the config API, which is gone: still accepted, ignored.
	Socket           string              `json:"socket,omitempty"`
	ClientCA         string              `json:"clientCA,omitempty"`
	ClientScopes     map[string][]string `json:"clientScopes,omitempty"`
	TokenFile        string              `json:"tokenFile,omitempty"`
	MetricsAuth      bool                `json:"metricsAuth,omitempty"`
	AllowedUpstreams []string            `json:"allowedUpstreams,omitempty"`
	AllowedListen    string              `json:"allowedListen,omitempty"`
	History          int                 `json:"history,omitempty"`
}

type cAdmin struct {
	AdminConfig
	cert *tls.Certificate
}

func compileAdmin(a AdminConfig, dir string) (*cAdmin, error) {
	if a.Socket != "" || a.ClientCA != "" || len(a.ClientScopes) > 0 || a.TokenFile != "" || a.MetricsAuth ||
		len(a.AllowedUpstreams) > 0 || a.AllowedListen != "" || a.History != 0 {
		warnOnce("admin: socket, tokenFile, clientCA, clientScopes, metricsAuth, allowedUpstreams, allowedListen and history are ignored: the config API is gone (reload with SIGHUP or by saving the file)")
	}
	if a.Listen == "" {
		if a.TLS.Cert != "" || a.TLS.Key != "" {
			return nil, fmt.Errorf("admin.tls needs admin.listen")
		}
		return nil, nil
	}
	c := &cAdmin{AdminConfig: a}
	if len(a.TLS.Certs) > 0 {
		return nil, fmt.Errorf("tls.certs is for targets; admin takes cert and key")
	}
	if a.TLS.Cert != "" || a.TLS.Key != "" {
		cert, err := tls.LoadX509KeyPair(rel(dir, a.TLS.Cert), rel(dir, a.TLS.Key))
		if err != nil {
			return nil, fmt.Errorf("tls: %w", err)
		}
		c.cert = &cert
	}
	return c, nil
}

// warnOnce logs a warning once per text (configs are compiled on every
// reload).
func warnOnce(msg string) {
	if _, seen := warned.LoadOrStore(msg, true); !seen {
		slog.Warn(msg)
	}
}

var warned sync.Map
