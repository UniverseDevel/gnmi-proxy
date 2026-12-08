// Command gnmi-proxy sits between a gNMI client and devices and adapts what
// the client sees: it renames strings both ways, answers some Get paths itself,
// filters replies and can inject errors, per device, from a YAML file that is
// reloaded when it changes. See README.md.
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"flag"
	"fmt"
	"log/slog"
	"math/big"
	"net"
	"os"
	"time"

	gnmipb "github.com/openconfig/gnmi/proto/gnmi"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
)

func main() {
	cfgPath := flag.String("config", "gnmi-proxy.yaml", "config file")
	verbose := flag.Bool("v", false, "log every rule hit and forwarded request")
	check := flag.Bool("check", false, "load and validate the config, then exit")
	flag.Parse()

	level := slog.LevelInfo
	if *verbose {
		level = slog.LevelDebug
	}
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level})))

	s, err := newStore(*cfgPath)
	if err != nil {
		slog.Error("Could not load config", "error", err)
		os.Exit(1)
	}
	if *check {
		fmt.Printf("%s: %d targets, %d profiles: ok\n", *cfgPath, len(s.cur.cfg.Targets), len(s.cur.cfg.Profiles))
		return
	}
	cfg := s.cur.cfg // listeners are fixed at start
	go s.watch(3 * time.Second)

	cert, err := serverCert(cfg.TLS)
	if err != nil {
		slog.Error("Could not set up TLS", "error", err)
		os.Exit(1)
	}
	creds := credentials.NewTLS(&tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})

	for _, t := range cfg.Targets {
		p, err := newProxy(t.Name, s)
		if err != nil {
			slog.Error("Could not set up target", "target", t.Name, "error", err)
			os.Exit(1)
		}
		lis, err := net.Listen("tcp", t.Listen)
		if err != nil {
			slog.Error("Could not listen", "target", t.Name, "listen", t.Listen, "error", err)
			os.Exit(1)
		}
		srv := grpc.NewServer(grpc.Creds(creds))
		gnmipb.RegisterGNMIServer(srv, p)
		slog.Info("Proxying", "target", t.Name, "listen", t.Listen, "upstream", t.Upstream, "profile", t.Profile)
		go func() {
			if err := srv.Serve(lis); err != nil {
				slog.Error("Listener stopped", "target", t.Name, "error", err)
				os.Exit(1)
			}
		}()
	}
	select {}
}

// serverCert loads the configured certificate, or makes a self-signed one.
func serverCert(c TLSConfig) (tls.Certificate, error) {
	if c.Cert != "" || c.Key != "" {
		return tls.LoadX509KeyPair(c.Cert, c.Key)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: "gnmi-proxy"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().AddDate(10, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"gnmi-proxy", "localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}
