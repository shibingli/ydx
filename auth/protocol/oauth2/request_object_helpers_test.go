package oauth2

import (
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/shibingli/ydx/auth/token/jose"
	"github.com/shibingli/ydx/json"
)

// requestObjectClaims builds a valid RFC 9101 claim set from authorization values. |
// requestObjectClaims 从授权参数构建合法的 RFC 9101 声明集。
func requestObjectClaims(clientID string, values url.Values, now time.Time) map[string]any {
	claims := map[string]any{
		"client_id": clientID,
		"iss":       clientID,
		"aud":       "https://auth.example",
		"iat":       now.Unix(),
		"exp":       now.Add(2 * time.Minute).Unix(),
		"jti":       "request-" + values.Get("state"),
	}
	for name, items := range values {
		if len(items) > 0 {
			claims[name] = items[0]
		}
	}
	return claims
}

// signRequestObject serializes and signs request-object claims. | signRequestObject 序列化并签名
// 请求对象声明。
func signRequestObject(t *testing.T, key *jose.Key, claims map[string]any) string {
	t.Helper()
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatalf("marshal request object: %v", err)
	}
	signed, err := jose.Sign(payload, key, jose.SignOptions{Alg: "ES256", Kid: key.Kid})
	if err != nil {
		t.Fatalf("sign request object: %v", err)
	}
	return signed
}

func TestRequestObjectHelpers(t *testing.T) {
	if _, ok := requestObjectTime(json.Number("123")); !ok {
		t.Fatal("json.Number time rejected")
	}
	if _, ok := requestObjectTime(int64(1)); !ok {
		t.Fatal("int64 time rejected")
	}
	if _, ok := requestObjectTime(int(1)); !ok {
		t.Fatal("int time rejected")
	}
	if _, ok := requestObjectTime("1"); ok {
		t.Fatal("string time accepted")
	}
	if _, ok := requestObjectTime(1.5); ok {
		t.Fatal("fractional time accepted")
	}
	if audience, err := requestObjectAudience([]string{"a"}); err != nil || !audience.Contains("a") {
		t.Fatalf("audience []string = %v err=%v", audience, err)
	}
	if _, err := requestObjectAudience(1); err == nil {
		t.Fatal("numeric audience accepted")
	}
	if _, err := requestObjectAudience([]any{"a", 2}); err == nil {
		t.Fatal("mixed audience accepted")
	}
	values, err := requestObjectParamValues(json.Number("7"))
	if err != nil || len(values) != 1 || values[0] != "7" {
		t.Fatalf("json number = %v err=%v", values, err)
	}
	if _, err := requestObjectParamValues(map[string]any{"a": "b"}); err != nil {
		t.Fatalf("object parameter: %v", err)
	}
	if _, err := requestObjectParamValues([]any{"a", "b"}); err != nil {
		t.Fatalf("array parameter: %v", err)
	}
	if _, err := requestObjectParamValues(struct{}{}); err == nil {
		t.Fatal("unsupported parameter accepted")
	}
	params, err := requestObjectValues(map[string]any{
		"client_id": "web", "iss": "web", "aud": []any{"https://auth.example"}, "exp": float64(1),
		"scope": "openid", "resource": []any{"https://api.example"},
	}, "web")
	if err != nil || params.Get("client_id") != "web" || params.Get("scope") != "openid" ||
		len(params["resource"]) != 1 || params.Get("iss") != "" {
		t.Fatalf("values = %v err=%v", params, err)
	}
	if !requestObjectAlgAllowed([]string{"ES256"}, "ES256") || requestObjectAlgAllowed(nil, "ES256") {
		t.Fatal("algorithm allow list")
	}
	if got := strings.Join(defaultRequestObjectSigningAlgs, ","); !strings.Contains(got, "RS256") {
		t.Fatalf("default algorithms = %s", got)
	}
}
