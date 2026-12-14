package main

import (
	"crypto/tls"
	"fmt"
)

// AdminConfig is the HTTP endpoint for /healthz, /readyz and /metrics.
type AdminConfig struct {
	// Listen is a TCP address, e.g. "127.0.0.1:9090".
	Listen string `json:"listen"`
	// TLS makes Listen serve HTTPS.
	TLS TLSConfig `json:"tls"`
}

type cAdmin struct {
	AdminConfig
	cert *tls.Certificate
}

func compileAdmin(a AdminConfig, dir string) (*cAdmin, error) {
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
