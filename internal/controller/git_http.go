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
	"net/http"
	"time"

	gogitclient "github.com/go-git/go-git/v5/plumbing/transport/client"
	gogithttp "github.com/go-git/go-git/v5/plumbing/transport/http"
)

var (
	// gitHTTP2SendPingTimeout is how long an HTTP/2 connection can go without
	// receiving a frame before a PING health check is sent.
	gitHTTP2SendPingTimeout = 30 * time.Second
	// gitHTTP2PingTimeout is how long to wait for a PING response before
	// closing the connection.
	gitHTTP2PingTimeout = 15 * time.Second
)

// ConfigureGitHTTPTransport makes go-git use an HTTP client that checks
// HTTP/2 connections with PING frames. Without this, a connection that is
// dropped silently stays in the pool and every GitRepository using it fails
// until the kernel times it out.
func ConfigureGitHTTPTransport() {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.HTTP2 = &http.HTTP2Config{
		SendPingTimeout: gitHTTP2SendPingTimeout,
		PingTimeout:     gitHTTP2PingTimeout,
	}
	c := gogithttp.NewClient(&http.Client{Transport: transport})
	gogitclient.InstallProtocol("http", c)
	gogitclient.InstallProtocol("https", c)
}
