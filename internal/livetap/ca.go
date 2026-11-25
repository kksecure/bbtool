package livetap

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"net"
	"sync"
	"time"
)

// certAuthority is the in-memory, per-process CA the tap uses to
// terminate TLS for the CONNECT tunnels it decrypts. It never leaves
// this process and is never installed anywhere (no system trust-store
// change): the only clients that trust it are bbtool's own Go HTTP
// clients whose TLS config httpproxy.Apply explicitly extended with
// RootCAs() -- every other client already skips verification
// (InsecureSkipVerify), the same tradeoff that already lets Burp
// intercept them.
type certAuthority struct {
	cert    *x509.Certificate
	key     *ecdsa.PrivateKey
	leafKey *ecdsa.PrivateKey
	pool    *x509.CertPool

	mu     sync.Mutex
	leaves map[string]*tls.Certificate
}

var (
	caOnce sync.Once
	caInst *certAuthority
	caErr  error
)

func getCA() (*certAuthority, error) {
	caOnce.Do(func() { caInst, caErr = newCA() })
	return caInst, caErr
}

func newCA() (*certAuthority, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          randSerial(),
		Subject:               pkix.Name{CommonName: "bbtool live-tap CA (in-memory)", Organization: []string{"bbtool"}},
		NotBefore:             time.Now().Add(-24 * time.Hour),
		NotAfter:              time.Now().Add(5 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	// SystemCertPool + our CA (not our CA alone): a transport Apply
	// extended keeps this pool even if it later ends up talking to a
	// real server directly (tap already stopped), and must still verify
	// that server against the real system roots exactly as before. On
	// Windows/macOS Go verifies against the platform roots AND the added
	// certs for a pool built this way.
	pool, perr := x509.SystemCertPool()
	if perr != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	pool.AddCert(cert)
	return &certAuthority{cert: cert, key: key, leafKey: leafKey, pool: pool, leaves: map[string]*tls.Certificate{}}, nil
}

func randSerial() *big.Int {
	n, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		return big.NewInt(time.Now().UnixNano())
	}
	return n
}

// leafFor returns (cached) a leaf certificate for host signed by the CA.
func (c *certAuthority) leafFor(host string) (*tls.Certificate, error) {
	if host == "" {
		host = "localhost"
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if l, ok := c.leaves[host]; ok {
		return l, nil
	}
	tmpl := &x509.Certificate{
		SerialNumber: randSerial(),
		Subject:      pkix.Name{CommonName: host},
		NotBefore:    time.Now().Add(-24 * time.Hour),
		NotAfter:     time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if ip := net.ParseIP(host); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{host}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, c.cert, &c.leafKey.PublicKey, c.key)
	if err != nil {
		return nil, fmt.Errorf("livetap: leaf cert for %s: %w", host, err)
	}
	leaf := &tls.Certificate{Certificate: [][]byte{der, c.cert.Raw}, PrivateKey: c.leafKey}
	if len(c.leaves) > 4096 { // bounded: hosts per process are finite but don't grow forever
		c.leaves = map[string]*tls.Certificate{}
	}
	c.leaves[host] = leaf
	return leaf, nil
}
