package token

import (
	"context"
	"encoding/base64"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/compliance-framework/plugin-k8s/auth"
	"k8s.io/client-go/rest"
)

const secret = "a-secret-token"

func TestBuildRESTConfig(t *testing.T) {
	cfg, err := (&Provider{}).BuildRESTConfig(context.Background(), auth.ClusterConfig{
		Name: "prod", Provider: auth.ProviderToken, Server: "https://kubernetes.example.com:6443/prod", Token: secret, CertificateAuthorityData: "Y2E=",
	})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Host != "https://kubernetes.example.com:6443/prod" || cfg.BearerToken != secret || string(cfg.CAData) != "ca" || cfg.Insecure {
		t.Errorf("the config has the host %q, the CA %q and insecure %t", cfg.Host, cfg.CAData, cfg.Insecure)
	}
}

func TestValidate(t *testing.T) {
	for name, tc := range map[string]struct {
		cluster auth.ClusterConfig
		want    string
	}{
		"no token":       {auth.ClusterConfig{Server: "https://kubernetes.example.com"}, "token"},
		"no server":      {auth.ClusterConfig{Token: secret}, "server"},
		"no scheme":      {auth.ClusterConfig{Token: secret, Server: "kubernetes.example.com"}, "server must be"},
		"another scheme": {auth.ClusterConfig{Token: secret, Server: "ftp://kubernetes.example.com"}, "server must be"},
		"a user":         {auth.ClusterConfig{Token: secret, Server: "https://" + secret + "@kubernetes.example.com"}, "server must be"},
		"a query":        {auth.ClusterConfig{Token: secret, Server: "https://kubernetes.example.com?a=" + secret}, "server must be"},
		"no base64":      {auth.ClusterConfig{Token: secret, Server: "https://kubernetes.example.com", CertificateAuthorityData: "-----BEGIN"}, "base64"},
	} {
		t.Run(name, func(t *testing.T) {
			err := Validate(tc.cluster)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got the error %v, want one with %q", err, tc.want)
			}
			if strings.Contains(err.Error(), secret) {
				t.Errorf("the error has the token in it: %v", err)
			}
		})
	}
}

// A server with a certificate of its own authority is trusted only when the cluster names that authority.
func TestCertificateAuthority(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+secret {
			w.WriteHeader(http.StatusUnauthorized)
		}
	}))
	defer server.Close()
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})

	for name, data := range map[string]string{"named": base64.StdEncoding.EncodeToString(ca), "not named": ""} {
		t.Run(name, func(t *testing.T) {
			cfg, err := (&Provider{}).BuildRESTConfig(context.Background(), auth.ClusterConfig{Name: "c", Server: server.URL, Token: secret, CertificateAuthorityData: data})
			if err != nil {
				t.Fatal(err)
			}
			client, err := rest.HTTPClientFor(cfg)
			if err != nil {
				t.Fatal(err)
			}
			resp, err := client.Get(server.URL)
			if err == nil {
				defer func() { _ = resp.Body.Close() }()
			}
			if data == "" && err == nil {
				t.Error("the server was trusted without its authority")
			}
			if data != "" && (err != nil || resp.StatusCode != http.StatusOK) {
				t.Errorf("the call ended with %v and %v", resp, err)
			}
		})
	}
}
