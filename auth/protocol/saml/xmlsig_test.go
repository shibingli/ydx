package saml

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/shibingli/ydx/auth"
)

// testCertificate returns a self-signed RSA certificate for XMLDSig tests. | testCertificate
// 返回用于 XMLDSig 测试的自签名 RSA 证书。
func testCertificate(t *testing.T) (*rsa.PrivateKey, *x509.Certificate) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "idp.example"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return key, cert
}

func TestSAMLXMLDSigRoundTrip(t *testing.T) {
	key, cert := testCertificate(t)
	spStore := NewMemoryStore()
	sp, err := NewServiceProvider(ServiceProviderConfig{
		EntityID:               "https://sp.example/metadata",
		ACSURL:                 "https://sp.example/saml/acs",
		IDPMetadata:            testMetadata(),
		Store:                  spStore,
		SignatureVerifier:      &XMLDSigVerifier{Certificates: []*x509.Certificate{cert}},
		RequireSignedAssertion: true,
		RequireSignedResponse:  true,
	})
	if err != nil {
		t.Fatal(err)
	}
	authnURL, err := sp.AuthnRequestURL("relay-signed")
	if err != nil {
		t.Fatal(err)
	}
	parsed, _ := url.Parse(authnURL)
	requestXML, err := DecodeRedirect(parsed.Query().Get("SAMLRequest"))
	if err != nil {
		t.Fatal(err)
	}
	idp, err := NewIdentityProvider(IdentityProviderConfig{
		AllowUnregisteredACS: true,
		EntityID:             "https://idp.example/metadata",
		SSOURL:               "https://idp.example/sso",
		Store:                NewMemoryStore(),
		Authenticator: AuthenticatorFunc(func(context.Context, *AuthnRequest) (*auth.Principal, error) {
			return &auth.Principal{Subject: "signed-user", Email: "signed@example.com", AuthTime: time.Now().UTC()}, nil
		}),
		Signer:        &XMLDSigSigner{PrivateKey: key, Certificate: cert, Exclusive: true},
		SignResponse:  true,
		SignAssertion: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	ssoResult, err := idp.ProcessAuthnRequest(context.Background(), &SSORequest{
		Encoded:    EncodePost(requestXML),
		RelayState: "relay-signed",
	})
	if err != nil {
		t.Fatalf("idp: %v", err)
	}
	if ssoResult.Action != SSOActionRespond || len(ssoResult.Document) == 0 {
		t.Fatalf("sso result = %+v", ssoResult)
	}
	responseXML := ssoResult.Document
	result, err := sp.ProcessResponse(context.Background(), &ACSRequest{Response: EncodePost(responseXML)})
	if err != nil {
		t.Fatalf("signed response rejected: %v", err)
	}
	if result.Principal.Subject != "signed-user" {
		t.Fatalf("principal = %+v", result.Principal)
	}
	// A tampered response must fail signature verification. | 被篡改的响应必须验签失败。
	tampered := strings.Replace(string(responseXML), "signed-user", "tampered-user", 1)
	if _, err := sp.ProcessResponse(context.Background(), &ACSRequest{Response: EncodePost([]byte(tampered))}); err == nil {
		t.Fatal("tampered signed response accepted")
	}
}
