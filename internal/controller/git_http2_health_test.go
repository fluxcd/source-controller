/*
Copyright 2026 The Flux authors

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package controller

import (
	"context"
	"encoding/pem"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"

	gogitclient "github.com/go-git/go-git/v5/plumbing/transport/client"
	gogithttp "github.com/go-git/go-git/v5/plumbing/transport/http"
	"net/url"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fluxcd/pkg/git"
	"github.com/fluxcd/pkg/git/gogit"
	"github.com/fluxcd/pkg/git/repository"
	"github.com/fluxcd/pkg/gittestserver"
)

// blackholeProxy forwards TCP between clients and a backend. Connections that
// are open when blackhole is called silently drop all traffic from then on,
// while connections accepted later are forwarded normally.
type blackholeProxy struct {
	ln    net.Listener
	dials atomic.Int32

	mu    sync.Mutex
	conns []*proxiedConn
}

type proxiedConn struct {
	client, server net.Conn
	dropped        atomic.Bool
}

func newBlackholeProxy(t *testing.T, backend string) *blackholeProxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &blackholeProxy{ln: ln}
	go p.serve(backend)
	t.Cleanup(p.close)
	return p
}

func (p *blackholeProxy) serve(backend string) {
	for {
		c, err := p.ln.Accept()
		if err != nil {
			return
		}
		s, err := net.Dial("tcp", backend)
		if err != nil {
			_ = c.Close()
			continue
		}
		p.dials.Add(1)
		pc := &proxiedConn{client: c, server: s}
		p.mu.Lock()
		p.conns = append(p.conns, pc)
		p.mu.Unlock()
		go pc.copy(c, s)
		go pc.copy(s, c)
	}
}

func (pc *proxiedConn) copy(dst, src net.Conn) {
	buf := make([]byte, 32*1024)
	for {
		n, err := src.Read(buf)
		if n > 0 && !pc.dropped.Load() {
			if _, werr := dst.Write(buf[:n]); werr != nil {
				return
			}
		}
		if err != nil {
			if !pc.dropped.Load() {
				_ = dst.Close()
				_ = src.Close()
			}
			return
		}
	}
}

func (p *blackholeProxy) blackhole() {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, pc := range p.conns {
		pc.dropped.Store(true)
	}
}

func (p *blackholeProxy) close() {
	_ = p.ln.Close()
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, pc := range p.conns {
		_ = pc.client.Close()
		_ = pc.server.Close()
	}
}

func TestGitHTTP2DeadConnectionRecovery(t *testing.T) {
	gitServer, err := gittestserver.NewTempGitServer()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.RemoveAll(gitServer.Root()) }()
	gitServer.AutoCreate()
	if err := gitServer.StartHTTP(); err != nil {
		t.Fatal(err)
	}
	defer gitServer.StopHTTP()

	repoPath := "/test.git"
	if _, err := initGitRepo(gitServer, "testdata/git/repository", git.DefaultBranch, repoPath); err != nil {
		t.Fatal(err)
	}

	// Put an HTTP/2 TLS front end in front of the Git server, since the
	// test Git server only speaks HTTP/1.1 over TLS.
	target, err := url.Parse(gitServer.HTTPAddress())
	if err != nil {
		t.Fatal(err)
	}
	var proto atomic.Value
	proxyHandler := httputil.NewSingleHostReverseProxy(target)
	frontend := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proto.Store(r.Proto)
		proxyHandler.ServeHTTP(w, r)
	}))
	frontend.EnableHTTP2 = true
	frontend.StartTLS()
	defer frontend.Close()

	caFile := t.TempDir() + "/ca.pem"
	if err := os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: frontend.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SSL_CERT_FILE", caFile)

	backend, err := url.Parse(frontend.URL)
	if err != nil {
		t.Fatal(err)
	}
	proxy := newBlackholeProxy(t, backend.Host)

	clone := func(timeout time.Duration) error {
		dir := t.TempDir()
		c, err := gogit.NewClient(dir, &git.AuthOptions{Transport: git.HTTPS}, gogit.WithDiskStorage())
		if err != nil {
			return err
		}
		defer c.Close()
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		_, err = c.Clone(ctx, "https://"+proxy.ln.Addr().String()+repoPath, repository.CloneConfig{
			Branch:       git.DefaultBranch,
			ShallowClone: true,
		})
		return err
	}

	gitHTTP2SendPingTimeout = time.Second
	gitHTTP2PingTimeout = time.Second
	ConfigureGitHTTPTransport()
	t.Cleanup(func() {
		gogitclient.InstallProtocol("http", gogithttp.DefaultClient)
		gogitclient.InstallProtocol("https", gogithttp.DefaultClient)
	})

	if err := clone(10 * time.Second); err != nil {
		t.Fatalf("first clone failed: %v", err)
	}
	if err := clone(10 * time.Second); err != nil {
		t.Fatalf("second clone failed: %v", err)
	}
	t.Logf("protocol: %v, backend connections: %d", proto.Load(), proxy.dials.Load())
	if proto.Load() != "HTTP/2.0" {
		t.Fatalf("expected HTTP/2, got %v", proto.Load())
	}
	if proxy.dials.Load() != 1 {
		t.Fatalf("expected the connection to be reused, got %d connections", proxy.dials.Load())
	}

	proxy.blackhole()

	if err := clone(2 * time.Second); err == nil {
		t.Fatal("clone over a blackholed connection unexpectedly succeeded")
	}

	// Give the HTTP/2 health check time to notice the dead connection.
	time.Sleep(4 * time.Second)

	start := time.Now()
	if err := clone(5 * time.Second); err != nil {
		t.Fatalf("clone after the connection died did not recover: %v (after %s, backend connections: %d)", err, time.Since(start), proxy.dials.Load())
	}
	t.Logf("recovered after %s, backend connections: %d", time.Since(start), proxy.dials.Load())
}
