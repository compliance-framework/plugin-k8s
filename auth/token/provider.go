package token

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/url"

	"github.com/compliance-framework/plugin-k8s/auth"
	"k8s.io/client-go/rest"
)

// Provider builds a rest.Config from the address of an API server and a bearer token, such as one of a service account.
type Provider struct{}

// Validate tells what is wrong with a cluster that uses this provider. No error has the token in it.
func Validate(cluster auth.ClusterConfig) error {
	if cluster.Token == "" {
		return errors.New("missing required token")
	}
	if cluster.Server == "" {
		return errors.New("missing required server")
	}
	address, err := url.Parse(cluster.Server)
	if err != nil || address.Scheme != "https" && address.Scheme != "http" || address.Host == "" ||
		address.User != nil || address.RawQuery != "" || address.Fragment != "" {
		return errors.New("server must be an absolute http or https address without a user, a query or a fragment")
	}
	if _, err := base64.StdEncoding.DecodeString(cluster.CertificateAuthorityData); err != nil {
		return errors.New("certificate_authority_data must be base64")
	}
	return nil
}

// BuildRESTConfig returns a rest.Config for the server, the token and the certificate authority of the cluster config.
func (p *Provider) BuildRESTConfig(_ context.Context, cluster auth.ClusterConfig) (*rest.Config, error) {
	if err := Validate(cluster); err != nil {
		return nil, fmt.Errorf("cluster %q: %w", cluster.Name, err)
	}
	ca, err := base64.StdEncoding.DecodeString(cluster.CertificateAuthorityData)
	if err != nil {
		return nil, fmt.Errorf("cluster %q: certificate_authority_data: %w", cluster.Name, err)
	}
	return &rest.Config{
		Host:            cluster.Server,
		BearerToken:     cluster.Token,
		TLSClientConfig: rest.TLSClientConfig{CAData: ca},
	}, nil
}
