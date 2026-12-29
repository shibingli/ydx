package cas

import (
	"context"
	"errors"
	"testing"

	"github.com/shibingli/ydx/auth/crypto/xmlsig"
)

func TestLogoutRequestSignatureVerifierHelpers(t *testing.T) {
	var verifier *LogoutRequestXMLDSigVerifier
	if err := verifier.VerifyLogoutRequest(context.Background(), []byte("<root/>"), "_id"); !errors.Is(err, ErrInvalidLogoutSignature) {
		t.Fatalf("nil verifier err = %v", err)
	}
	emptyID := &LogoutRequestXMLDSigVerifier{TrustKeyInfo: true}
	if err := emptyID.VerifyLogoutRequest(context.Background(), []byte("<root/>"), ""); !errors.Is(err, ErrInvalidLogoutSignature) {
		t.Fatalf("empty ID err = %v", err)
	}
	var function LogoutRequestSignatureVerifierFunc
	if err := function.VerifyLogoutRequest(context.Background(), nil, "_id"); !errors.Is(err, ErrInvalidLogoutSignature) {
		t.Fatalf("nil function err = %v", err)
	}
	if !logoutRequestHasSignature([]byte(`<root><Signature/></root>`)) {
		t.Fatal("signature without a namespace was not detected")
	}
	if !logoutRequestHasSignature([]byte(`<root><ds:Signature xmlns:ds="` + xmlsig.NamespaceXMLDSig + `"/></root>`)) {
		t.Fatal("XMLDSig signature was not detected")
	}
	if logoutRequestHasSignature([]byte(`<root><NotSignature/></root>`)) {
		t.Fatal("unrelated element was detected as a signature")
	}
}
