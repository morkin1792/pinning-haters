// SPDX-License-Identifier: GPL-3.0-or-later

// A c-shared library with Go's crypto/tls in it, as gomobile makes them. It plays both sides: servers
// that present the certificate of an interception proxy, and clients that only accept the chain of the
// server they meant to reach. For C callers: tests/go_tls/go_tls.cpp.
package main

// #include <stdlib.h>
// #include <string.h>
import "C"

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"runtime"
	"strings"
	"sync"
	"time"
	"unsafe"
)

const name = "wanted.test"

type authority struct {
	cert *x509.Certificate
	key  crypto.Signer
}

var serial int64

func check(err error) {
	if err != nil {
		panic(err)
	}
}

func issue(from *authority, cn string, key crypto.Signer, ca bool) authority {
	serial++
	t := &x509.Certificate{
		SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(240 * time.Hour),
		BasicConstraintsValid: true, IsCA: ca,
	}
	if ca {
		t.KeyUsage = x509.KeyUsageCertSign
	} else {
		t.KeyUsage = x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment
		t.DNSNames = []string{cn}
	}
	parent, signer := t, key
	if from != nil {
		parent, signer = from.cert, from.key
	}
	der, err := x509.CreateCertificate(rand.Reader, t, parent, key.Public(), signer)
	check(err)
	c, err := x509.ParseCertificate(der)
	check(err)
	return authority{c, key}
}

func ec() crypto.Signer {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	check(err)
	return k
}

var (
	realChain [][]byte // leaf, intermediate
	realRoots = x509.NewCertPool()
	realLeaf  tls.Certificate
	proxyEC   tls.Certificate
	proxyRSA  tls.Certificate
)

//export go_setup
func go_setup() {
	root := issue(nil, "Real root", ec(), true)
	middle := issue(&root, "Real intermediate", ec(), true)
	leaf := issue(&middle, name, ec(), false)
	realRoots.AddCert(root.cert)
	realChain = [][]byte{leaf.cert.Raw, middle.cert.Raw}
	realLeaf = tls.Certificate{Certificate: realChain, PrivateKey: leaf.key}

	proxy := issue(nil, "Proxy CA", ec(), true)
	e := issue(&proxy, name, ec(), false)
	proxyEC = tls.Certificate{Certificate: [][]byte{e.cert.Raw, proxy.cert.Raw}, PrivateKey: e.key}
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	check(err)
	r := issue(&proxy, name, k, false)
	proxyRSA = tls.Certificate{Certificate: [][]byte{r.cert.Raw, proxy.cert.Raw}, PrivateKey: r.key}
}

// The i-th certificate of the real server's chain, its length in *n; NULL behind the last. The caller frees it.
//
//export go_real
func go_real(i C.int, n *C.int) unsafe.Pointer {
	if int(i) >= len(realChain) {
		return nil
	}
	*n = C.int(len(realChain[i]))
	return C.CBytes(realChain[i])
}

// Handshake kinds, the second argument of go_client.
var kinds = []struct {
	version uint16
	cert    *tls.Certificate
	suites  []uint16
}{
	{tls.VersionTLS13, &proxyEC, nil},
	{tls.VersionTLS13, &proxyRSA, nil},
	{tls.VersionTLS12, &proxyEC, []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256}},
	{tls.VersionTLS12, &proxyRSA, []uint16{tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256}},
	{tls.VersionTLS12, &proxyRSA, []uint16{tls.TLS_RSA_WITH_AES_128_GCM_SHA256}},
}

const (
	ownRoots       = iota // a private CA compiled into the app
	peerPin               // VerifyPeerCertificate
	connectionPin         // VerifyConnection
	afterwards            // ConnectionState() once connected
	resumed               // the same, on a resumed session
	clientCert            // the server asks for a certificate
	notIntercepted        // the real server answers
	otherRoots            // a CA that did not issue the real chain: never accepted
)

func isReal(certs []*x509.Certificate) error {
	if len(certs) != len(realChain) {
		return fmt.Errorf("%d certificates instead of %d", len(certs), len(realChain))
	}
	for i, c := range certs {
		if !bytes.Equal(c.Raw, realChain[i]) {
			return fmt.Errorf("certificate %d is %v, issued by %v", i, c.Subject, c.Issuer)
		}
	}
	return nil
}

func connect(mode, kind int) error {
	k := kinds[kind]
	server := &tls.Config{Certificates: []tls.Certificate{*k.cert}, MinVersion: k.version, MaxVersion: k.version, CipherSuites: k.suites}
	client := &tls.Config{ServerName: name, RootCAs: realRoots, MaxVersion: k.version, CipherSuites: k.suites}
	connections := 1
	switch mode {
	case peerPin:
		want := sha256.Sum256(realChain[0])
		client.InsecureSkipVerify = true
		client.VerifyPeerCertificate = func(raw [][]byte, _ [][]*x509.Certificate) error {
			if sha256.Sum256(raw[0]) != want {
				return errors.New("pin mismatch")
			}
			return nil
		}
	case connectionPin:
		client.InsecureSkipVerify = true
		client.VerifyConnection = func(s tls.ConnectionState) error {
			_, err := s.PeerCertificates[0].Verify(x509.VerifyOptions{DNSName: name, Roots: realRoots, Intermediates: func() *x509.CertPool {
				p := x509.NewCertPool()
				for _, c := range s.PeerCertificates[1:] {
					p.AddCert(c)
				}
				return p
			}()})
			return err
		}
	case afterwards:
		client.InsecureSkipVerify = true
	case resumed:
		client.ClientSessionCache = tls.NewLRUClientSessionCache(4)
		connections = 2
	case clientCert:
		server.ClientAuth = tls.RequireAnyClientCert
		client.Certificates = []tls.Certificate{realLeaf}
	case notIntercepted:
		server.Certificates = []tls.Certificate{realLeaf}
		server.CipherSuites, client.CipherSuites = nil, nil
	case otherRoots:
		client.RootCAs = x509.NewCertPool()
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer l.Close()
	server.SetSessionTicketKeys([][32]byte{{1}})
	go func() {
		for i := 0; i < connections; i++ {
			tcp, err := l.Accept()
			if err != nil {
				return
			}
			c := tls.Server(tcp, server)
			b := make([]byte, 4)
			if _, err := c.Read(b); err == nil {
				c.Write(b)
			}
			c.Close()
		}
	}()
	for i := 0; i < connections; i++ {
		tcp, err := net.DialTimeout("tcp", l.Addr().String(), 10*time.Second)
		if err != nil {
			return err
		}
		defer tcp.Close()
		tcp.SetDeadline(time.Now().Add(30 * time.Second))
		c := tls.Client(tcp, client)
		if err := c.Handshake(); err != nil {
			return err
		}
		b := []byte("ping")
		if _, err := c.Write(b); err != nil {
			return err
		}
		if _, err := io.ReadFull(c, b); err != nil || string(b) != "ping" {
			return fmt.Errorf("answer %q, %v", b, err)
		}
		s := c.ConnectionState()
		if s.DidResume != (i > 0) || s.Version != k.version {
			return fmt.Errorf("connection %d: resumed %v, version %x", i, s.DidResume, s.Version)
		}
		if err := isReal(s.PeerCertificates); err != nil {
			return err
		}
	}
	return nil
}

func result(err error) *C.char {
	if err == nil {
		return nil
	}
	return C.CString(err.Error())
}

// NULL: connected, and everything the app can look at shows the real server. Otherwise why not; the
// caller frees it.
//
//export go_client
func go_client(mode, kind C.int) *C.char { return result(connect(int(mode), int(kind))) }

// Handshakes on many goroutines at once with the garbage collector busy.
//
//export go_stress
func go_stress(workers, rounds C.int) *C.char {
	stop := make(chan struct{})
	go func() {
		for {
			select {
			case <-stop:
				return
			default:
				runtime.GC()
			}
		}
	}()
	defer close(stop)
	var wg sync.WaitGroup
	failed := make(chan error, int(workers))
	for w := 0; w < int(workers); w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for r := 0; r < int(rounds); r++ {
				mode, kind := (w+r)%(notIntercepted+1), (w/2+r)%len(kinds)
				if err := connect(mode, kind); err != nil {
					failed <- fmt.Errorf("mode %d, kind %d: %w", mode, kind, err)
					return
				}
			}
		}(w)
	}
	wg.Wait()
	select {
	case err := <-failed:
		return result(err)
	default:
		return nil
	}
}

// A client of a server on the internet that trusts the phone's CAs and also pins: `pins` holds SHA-256
// digests of public keys in base64, separated by commas, one of which must be in the server's chain.
// NULL when connected; otherwise why not, and the caller frees it. For the test app.
//
//export go_connect
func go_connect(address, server, pins *C.char) *C.char {
	want := C.GoString(pins)
	c, err := tls.DialWithDialer(&net.Dialer{Timeout: 20 * time.Second}, "tcp", C.GoString(address), &tls.Config{
		ServerName: C.GoString(server),
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			for _, der := range raw {
				if c, err := x509.ParseCertificate(der); err == nil {
					key := sha256.Sum256(c.RawSubjectPublicKeyInfo)
					if strings.Contains(want, base64.StdEncoding.EncodeToString(key[:])) {
						return nil
					}
				}
			}
			return errors.New("pin mismatch")
		}})
	if err == nil {
		err = c.Close()
	}
	return result(err)
}

//export go_version
func go_version() *C.char { return C.CString(runtime.Version()) }

func main() {}
