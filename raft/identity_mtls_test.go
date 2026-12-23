package raft

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// mtlsCA is a throwaway certificate authority for transport TLS tests. |
// mtlsCA 是传输 TLS 测试使用的临时证书颁发机构。
type mtlsCA struct {
	cert *x509.Certificate
	key  ed25519.PrivateKey
	pool *x509.CertPool
}

// newMTLSCA creates a self-signed CA usable as a root for both directions. |
// newMTLSCA 创建可用作双向根证书的自签名 CA。
func newMTLSCA(t *testing.T) *mtlsCA {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "ydx-raft-test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		t.Fatalf("create CA certificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse CA certificate: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return &mtlsCA{cert: cert, key: priv, pool: pool}
}

// issue signs one server or client certificate under the CA. |
// issue 在 CA 下签发一张服务端或客户端证书。
func (ca *mtlsCA) issue(t *testing.T, cn string, server bool) tls.Certificate {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate leaf key: %v", err)
	}
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		t.Fatalf("serial: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	if server {
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		tmpl.DNSNames = []string{"localhost"}
		tmpl.IPAddresses = []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")}
	} else {
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, pub, ca.key)
	if err != nil {
		t.Fatalf("sign certificate: %v", err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
}

// mtlsPeerConfig builds the single config a TCP transport uses for both
// listening and dialing: it presents its own certificate, verifies servers
// with RootCAs and requires a verified client certificate with ClientCAs. |
// mtlsPeerConfig 构建 TCP 传输监听与拨号共用的配置：出示自身证书，用 RootCAs
// 校验服务端，并用 ClientCAs 要求经过校验的客户端证书。
func mtlsPeerConfig(cert tls.Certificate, ca *x509.CertPool) *tls.Config {
	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		RootCAs:      ca,
		ClientCAs:    ca,
		ClientAuth:   tls.RequireAndVerifyClientCert,
		MinVersion:   tls.VersionTLS12,
	}
}

// tls12ClientConfig builds a dialing-only config capped at TLS 1.2 so a
// rejected client certificate fails during the handshake deterministically. |
// tls12ClientConfig 构建仅拨号、上限 TLS 1.2 的配置，使被拒绝的客户端证书在握手
// 阶段确定失败。
func tls12ClientConfig(cert *tls.Certificate, ca *x509.CertPool) *tls.Config {
	cfg := &tls.Config{
		RootCAs:    ca,
		MinVersion: tls.VersionTLS12,
		MaxVersion: tls.VersionTLS12,
	}
	if cert != nil {
		cfg.Certificates = []tls.Certificate{*cert}
	}
	return cfg
}

// TestTCPTransportMutualTLS verifies the TCP transport dial and listen paths
// complete a mutual TLS handshake and deliver a frame only when both sides
// present certificates signed by the shared CA. |
// TestTCPTransportMutualTLS 验证 TCP 传输的拨号与监听路径完成双向 TLS 握手，且只有
// 双方都出示由共享 CA 签发的证书时才投递帧。
func TestTCPTransportMutualTLS(t *testing.T) {
	ca := newMTLSCA(t)
	serverCert := ca.issue(t, "raft-node-1", true)
	clientCert := ca.issue(t, "raft-node-2", false)
	secret := []byte("raft-mtls-test-secret-0123456789")
	newTransport := func() *TCPTransport {
		t.Helper()
		tr, err := NewTCPTransport(TCPTransportOptions{
			ListenAddr:   "127.0.0.1:0",
			TLSConfig:    mtlsPeerConfig(serverCert, ca.pool),
			SharedSecret: secret,
		})
		if err != nil {
			t.Fatalf("mutual TLS transport: %v", err)
		}
		return tr
	}
	receiver := newTransport()
	defer receiver.Close()
	in := make(chan Message, 8)
	if err := receiver.Start(func(m Message) { in <- m }); err != nil {
		t.Fatal(err)
	}
	sender, err := NewTCPTransport(TCPTransportOptions{
		ListenAddr:   "127.0.0.1:0",
		TLSConfig:    mtlsPeerConfig(clientCert, ca.pool),
		SharedSecret: secret,
	})
	if err != nil {
		t.Fatalf("client transport: %v", err)
	}
	defer sender.Close()
	if err := sender.Start(func(Message) {}); err != nil {
		t.Fatal(err)
	}
	sender.UpdatePeer(1, receiver.Addr())
	if err := sender.Send(context.Background(), []Message{
		{Type: MsgHeartbeat, From: 2, To: 1, Term: 1},
	}); err != nil {
		t.Fatalf("mutual TLS Send: %v", err)
	}
	m := waitIdentityMessage(t, in, 3*time.Second)
	if m.From != 2 || m.To != 1 {
		t.Fatalf("delivered %+v", m)
	}

	// A good client certificate completes a direct transport dial. |
	// 合法客户端证书可以完成直接传输拨号。
	good := &tcpBackend{tlsConfig: tls12ClientConfig(&clientCert, ca.pool)}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	conn, err := good.dial(ctx, receiver.Addr())
	cancel()
	if err != nil {
		t.Fatalf("mutual TLS dial with valid client cert: %v", err)
	}
	_ = conn.Close()

	// A client certificate from another CA is rejected during the handshake. |
	// 来自另一个 CA 的客户端证书会在握手阶段被拒绝。
	rogueCA := newMTLSCA(t)
	rogueCert := rogueCA.issue(t, "rogue-client", false)
	bad := &tcpBackend{tlsConfig: tls12ClientConfig(&rogueCert, ca.pool)}
	ctx, cancel = context.WithTimeout(context.Background(), 3*time.Second)
	conn, err = bad.dial(ctx, receiver.Addr())
	cancel()
	if err == nil {
		_ = conn.Close()
		t.Fatal("transport dial accepted a client certificate from an untrusted CA")
	}

	// A client that presents no certificate is rejected as well. |
	// 不出示证书的客户端同样被拒绝。
	none := &tcpBackend{tlsConfig: tls12ClientConfig(nil, ca.pool)}
	ctx, cancel = context.WithTimeout(context.Background(), 3*time.Second)
	conn, err = none.dial(ctx, receiver.Addr())
	cancel()
	if err == nil {
		_ = conn.Close()
		t.Fatal("transport dial succeeded without a client certificate")
	}
}

// TestHTTPTransportMutualTLS verifies the HTTP transport posts through a real
// mTLS http.Server, that a trusted client certificate delivers a frame, and
// that untrusted or missing client certificates are rejected. |
// TestHTTPTransportMutualTLS 验证 HTTP 传输通过真实 mTLS http.Server 投递：可信客户端
// 证书可送达帧，不可信或缺失的客户端证书被拒绝。
func TestHTTPTransportMutualTLS(t *testing.T) {
	ca := newMTLSCA(t)
	clientCert := ca.issue(t, "raft-http-client", false)
	secret := []byte("raft-http-mtls-secret-0123456789")
	receiver, err := NewHTTPTransport(HTTPTransportOptions{
		SharedSecret: secret,
		FrameMaxAge:  -1,
	})
	if err != nil {
		t.Fatalf("receiver transport: %v", err)
	}
	defer receiver.Close()
	in := make(chan Message, 8)
	if err := receiver.Start(func(m Message) { in <- m }); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(receiver.Handler())
	srv.TLS = &tls.Config{
		ClientAuth: tls.RequireAndVerifyClientCert,
		ClientCAs:  ca.pool,
		MinVersion: tls.VersionTLS12,
	}
	srv.StartTLS()
	defer srv.Close()
	serverPool := x509.NewCertPool()
	serverPool.AddCert(srv.Certificate())

	clientTLS := tls12ClientConfig(&clientCert, serverPool)
	httpClient := &http.Client{Transport: &http.Transport{TLSClientConfig: clientTLS}, Timeout: 5 * time.Second}
	sender, err := NewHTTPTransport(HTTPTransportOptions{
		Client:       httpClient,
		SharedSecret: secret,
		FrameMaxAge:  -1,
	})
	if err != nil {
		t.Fatalf("sender transport: %v", err)
	}
	defer sender.Close()
	if err := sender.Start(func(Message) {}); err != nil {
		t.Fatal(err)
	}
	sender.UpdatePeer(1, srv.URL)
	if err := sender.Send(context.Background(), []Message{
		{Type: MsgHeartbeat, From: 2, To: 1, Term: 2},
	}); err != nil {
		t.Fatalf("mutual TLS Send: %v", err)
	}
	m := waitIdentityMessage(t, in, 3*time.Second)
	if m.From != 2 || m.To != 1 {
		t.Fatalf("delivered %+v", m)
	}

	// A direct request without a client certificate must fail. |
	// 不带客户端证书的直接请求必须失败。
	noCert := &http.Client{
		Transport: &http.Transport{TLSClientConfig: tls12ClientConfig(nil, serverPool)},
		Timeout:   5 * time.Second,
	}
	if resp, err := noCert.Get(srv.URL + defaultHTTPPath); err == nil {
		_ = resp.Body.Close()
		t.Fatal("HTTPS server accepted a request without a client certificate")
	}
	// A client certificate from another CA must fail too. |
	// 来自另一个 CA 的客户端证书同样必须失败。
	rogueCA := newMTLSCA(t)
	rogueCert := rogueCA.issue(t, "rogue-http-client", false)
	rogue := &http.Client{
		Transport: &http.Transport{TLSClientConfig: tls12ClientConfig(&rogueCert, serverPool)},
		Timeout:   5 * time.Second,
	}
	if resp, err := rogue.Get(srv.URL + defaultHTTPPath); err == nil {
		_ = resp.Body.Close()
		t.Fatal("HTTPS server accepted a client certificate from an untrusted CA")
	}

	// The transport path itself records a drop when its client has no
	// certificate instead of delivering a frame. | 客户端没有证书时，传输路径记录丢弃
	// 而不是投递帧。
	badSender, err := NewHTTPTransport(HTTPTransportOptions{
		Client: &http.Client{
			Transport: &http.Transport{TLSClientConfig: tls12ClientConfig(nil, serverPool)},
			Timeout:   5 * time.Second,
		},
		SharedSecret: secret,
		FrameMaxAge:  -1,
	})
	if err != nil {
		t.Fatalf("bad sender transport: %v", err)
	}
	defer badSender.Close()
	if err := badSender.Start(func(Message) {}); err != nil {
		t.Fatal(err)
	}
	badSender.UpdatePeer(1, srv.URL)
	if err := badSender.Send(context.Background(), []Message{
		{Type: MsgHeartbeat, From: 2, To: 1, Term: 3},
	}); err != nil {
		t.Fatalf("bad sender Send: %v", err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for badSender.Drops() == 0 {
		if time.Now().After(deadline) {
			t.Fatal("mTLS failure was not recorded as a transport drop")
		}
		time.Sleep(10 * time.Millisecond)
	}
	select {
	case m := <-in:
		t.Fatalf("unauthenticated frame was delivered: %+v", m)
	default:
	}
}
