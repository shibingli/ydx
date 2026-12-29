package saml

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"net/url"
	"testing"
	"time"

	"github.com/shibingli/ydx/auth"
)

// testMetadata returns IdP metadata pointing at example URLs. | testMetadata 返回指向示例 URL 的 IdP 元数据。
func testMetadata() *EntityDescriptor {
	return &EntityDescriptor{
		EntityID: "https://idp.example/metadata",
		IDPSSODescriptor: &IDPSSODescriptor{
			ProtocolSupportEnumeration: NamespaceProtocol,
			SingleSignOnService: []Endpoint{
				{Binding: BindingHTTPRedirect, Location: "https://idp.example/sso"},
				{Binding: BindingHTTPPost, Location: "https://idp.example/sso"},
			},
			SingleLogoutService: []Endpoint{
				{Binding: BindingHTTPRedirect, Location: "https://idp.example/slo"},
			},
		},
	}
}

func TestSPAuthnRequestAndIdPResponse(t *testing.T) {
	spStore := NewMemoryStore()
	sp, err := NewServiceProvider(ServiceProviderConfig{
		EntityID:          "https://sp.example/metadata",
		ACSURL:            "https://sp.example/saml/acs",
		IDPMetadata:       testMetadata(),
		Store:             spStore,
		AllowIDPInitiated: false,
		AllowUnsigned:     true,
	})
	if err != nil {
		t.Fatalf("sp: %v", err)
	}
	authnURL, err := sp.AuthnRequestURL("relay-1")
	if err != nil {
		t.Fatalf("authn url: %v", err)
	}
	parsed, err := url.Parse(authnURL)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Query().Get("RelayState") != "relay-1" || parsed.Query().Get("SAMLRequest") == "" {
		t.Fatalf("authn url = %s", authnURL)
	}
	requestXML, err := DecodeRedirect(parsed.Query().Get("SAMLRequest"))
	if err != nil {
		t.Fatalf("decode request: %v", err)
	}
	request, err := ParseAuthnRequest(requestXML)
	if err != nil {
		t.Fatalf("parse request: %v", err)
	}
	if request.Issuer.Value != sp.Config().EntityID || request.AssertionConsumerServiceURL != sp.Config().ACSURL {
		t.Fatalf("request = %+v", request)
	}

	idpStore := NewMemoryStore()
	idp, err := NewIdentityProvider(IdentityProviderConfig{
		AllowUnregisteredACS: true,
		EntityID:             "https://idp.example/metadata",
		SSOURL:               "https://idp.example/sso",
		Store:                idpStore,
		Authenticator: AuthenticatorFunc(func(context.Context, *AuthnRequest) (*auth.Principal, error) {
			return &auth.Principal{
				Subject:     "user-1",
				Email:       "alice@example.com",
				DisplayName: "Alice",
				AuthTime:    time.Now().UTC(),
				AMR:         []string{"pwd"},
			}, nil
		}),
		SignResponse:  false,
		SignAssertion: false,
	})
	if err != nil {
		t.Fatalf("idp: %v", err)
	}
	post := &SSORequest{Encoded: EncodePost(requestXML), RelayState: "relay-1"}
	ssoResult, err := idp.ProcessAuthnRequest(context.Background(), post)
	if err != nil {
		t.Fatalf("idp: %v", err)
	}
	if ssoResult.Action != SSOActionRespond || ssoResult.ACSURL != sp.Config().ACSURL || ssoResult.RelayState != "relay-1" {
		t.Fatalf("sso result = %+v", ssoResult)
	}
	result, err := sp.ProcessResponse(context.Background(), &ACSRequest{
		Response:   EncodePost(ssoResult.Document),
		RelayState: ssoResult.RelayState,
	})
	if err != nil {
		t.Fatalf("parse response: %v", err)
	}
	if result.Principal.Subject != "user-1" || result.Principal.Email != "alice@example.com" {
		t.Fatalf("principal = %+v", result.Principal)
	}
	if result.RelayState != "relay-1" {
		t.Fatalf("relay state = %q", result.RelayState)
	}
	// Replay of the same assertion is rejected. | 同一断言重放会被拒绝。
	replay := &ACSRequest{Response: EncodePost(ssoResult.Document)}
	if _, err := sp.ProcessResponse(context.Background(), replay); err == nil {
		t.Fatal("replayed response accepted")
	}
}

func TestRedirectSignatureHMAC(t *testing.T) {
	request := "compressed-request"
	params := url.Values{"SAMLRequest": {request}}
	secret := []byte("0123456789abcdef0123456789abcdef")
	if err := SignRedirect(params, secret, SigAlgHMACSHA256, "relay"); err != nil {
		t.Fatalf("sign: %v", err)
	}
	if err := VerifyRedirect(params, nil, secret, nil, "relay"); err != nil {
		t.Fatalf("verify: %v", err)
	}
	if err := VerifyRedirect(params, nil, secret, nil, "other"); err == nil {
		t.Fatal("tampered relay accepted")
	}
}

func TestRedirectSignatureRSA(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	request := "compressed-request"
	params := url.Values{"SAMLRequest": {request}}
	if err := SignRedirect(params, key, SigAlgRSASHA256, "relay"); err != nil {
		t.Fatalf("sign: %v", err)
	}
	pub := &key.PublicKey
	// VerifyRedirect requires certificates; use a helper call through verifyRedirectWithKey. | VerifyRedirect
	// 需要证书；通过 verifyRedirectWithKey 辅助调用。
	signing := RedirectSigningString(request, "relay", SigAlgRSASHA256)
	signature, err := base64Decode(params.Get("Signature"))
	if err != nil {
		t.Fatal(err)
	}
	if err := verifyRedirectWithKey(signing, signature, pub, SigAlgRSASHA256); err != nil {
		t.Fatalf("verify: %v", err)
	}
}

func TestMetadataRoundTrip(t *testing.T) {
	metadata := testMetadata()
	data, err := metadata.Marshal()
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	parsed, err := ParseEntityDescriptor(data)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if parsed.EntityID != metadata.EntityID || parsed.SSOURL(BindingHTTPRedirect) != "https://idp.example/sso" {
		t.Fatalf("parsed = %+v", parsed)
	}
}
