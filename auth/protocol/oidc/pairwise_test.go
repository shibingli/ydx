package oidc

import (
	"testing"

	"github.com/shibingli/ydx/auth/protocol/oauth2"
)

func TestPairwiseSubjects(t *testing.T) {
	firstSubject := PairwiseSubject("user-1", "sector-a", "salt")
	secondSubject := PairwiseSubject("user-1", "sector-a", "salt")
	if firstSubject != secondSubject {
		t.Fatal("pairwise subject is not deterministic")
	}
	if PairwiseSubject("user-1", "sector-a", "salt") == PairwiseSubject("user-2", "sector-a", "salt") ||
		PairwiseSubject("user-1", "sector-a", "salt") == PairwiseSubject("user-1", "sector-b", "salt") ||
		PairwiseSubject("user-1", "sector-a", "salt") == PairwiseSubject("user-1", "sector-a", "pepper") {
		t.Fatal("pairwise subject does not vary by input")
	}
	for _, raw := range []string{"https://EXAMPLE.com/x", "https://example.com:8443/x"} {
		if got := SectorHost(raw); got != "example.com" {
			t.Fatalf("SectorHost(%q) = %q", raw, got)
		}
	}
	if SectorHost("") != "" || SectorHost("%zz") != "%zz" {
		t.Fatal("sectorHost fallback")
	}

	pairwise := &Provider{config: ProviderConfig{SubjectType: SubjectTypePairwise, PairwiseSalt: "salt"}}
	client := &oauth2.Client{ID: "web", RedirectURIs: []string{"https://rp.example/cb"}}
	subject := pairwise.SubjectForClient(client, "user-1")
	if subject == "user-1" || subject != PairwiseSubject("user-1", "rp.example", "salt") {
		t.Fatalf("pairwise subject = %q", subject)
	}
	withSectorURI := &oauth2.Client{ID: "web", SectorIdentifierURI: "https://SECTOR.example/sector.json", RedirectURIs: []string{"https://rp.example/cb"}}
	if got := pairwise.SubjectForClient(withSectorURI, "user-1"); got != PairwiseSubject("user-1", "sector.example", "salt") {
		t.Fatalf("sector uri subject = %q", got)
	}
	publicClient := &oauth2.Client{ID: "web", SubjectType: SubjectTypePublic, RedirectURIs: []string{"https://rp.example/cb"}}
	if pairwise.SubjectForClient(publicClient, "user-1") != "user-1" {
		t.Fatal("client subject_type override")
	}
	public := &Provider{config: ProviderConfig{SubjectType: SubjectTypePublic}}
	if public.SubjectForClient(client, "user-1") != "user-1" {
		t.Fatal("public subject")
	}
	custom := &Provider{config: ProviderConfig{SubjectType: SubjectTypePairwise, PairwiseSalt: "salt", SectorIdentifier: func(*oauth2.Client) string {
		return "company"
	}}}
	if got := custom.SubjectForClient(client, "user-1"); got != PairwiseSubject("user-1", "company", "salt") {
		t.Fatalf("custom sector = %q", got)
	}
}
