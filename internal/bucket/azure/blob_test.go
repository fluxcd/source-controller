/*
Copyright 2022 The Flux authors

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

package azure

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"testing"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"
	"github.com/Azure/azure-sdk-for-go/sdk/storage/azblob"
	"github.com/Azure/azure-sdk-for-go/sdk/storage/azblob/bloberror"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"

	sourcev1 "github.com/fluxcd/source-controller/api/v1"
	testlistener "github.com/fluxcd/source-controller/tests/listener"
	testproxy "github.com/fluxcd/source-controller/tests/proxy"
)

func TestNewClientAndBucketExistsWithProxy(t *testing.T) {
	g := NewWithT(t)

	proxyAddr, _ := testproxy.New(t)

	// start mock bucket server
	bucketListener, bucketAddr, _ := testlistener.New(t)
	bucketEndpoint := fmt.Sprintf("http://%s", bucketAddr)
	bucketHandler := http.NewServeMux()
	bucketHandler.HandleFunc("GET /podinfo", func(w http.ResponseWriter, r *http.Request) {
		// verify query params comp=list&maxresults=1&restype=container
		q := r.URL.Query()
		g.Expect(q.Get("comp")).To(Equal("list"))
		g.Expect(q.Get("maxresults")).To(Equal("1"))
		g.Expect(q.Get("restype")).To(Equal("container"))
		// the azure library does not expose the struct for this response
		// and copying its definition yields a strange "unsupported type"
		// error when marshaling to xml, so we just hardcode a valid response
		// here
		resp := fmt.Sprintf(`<?xml version="1.0" encoding="utf-8"?>
<EnumerationResults ContainerName="%s/podinfo">
<MaxResults>1</MaxResults>
<Blobs />
<NextMarker />
</EnumerationResults>`, bucketEndpoint)
		_, err := w.Write([]byte(resp))
		g.Expect(err).ToNot(HaveOccurred())
	})
	bucketServer := &http.Server{
		Addr:    bucketAddr,
		Handler: bucketHandler,
	}
	go bucketServer.Serve(bucketListener)
	defer bucketServer.Shutdown(context.Background())

	tests := []struct {
		name     string
		endpoint string
		proxyURL *url.URL
		err      string
	}{
		{
			name:     "with correct proxy",
			endpoint: bucketEndpoint,
			proxyURL: &url.URL{Scheme: "http", Host: proxyAddr},
		},
		{
			name:     "with incorrect proxy",
			endpoint: bucketEndpoint,
			proxyURL: &url.URL{Scheme: "http", Host: fmt.Sprintf("localhost:%d", 1)},
			err:      "connection refused",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)

			bucket := &sourcev1.Bucket{
				Spec: sourcev1.BucketSpec{
					Endpoint: tt.endpoint,
				},
			}

			client, err := NewClient(t.Context(),
				bucket,
				WithProxyURL(tt.proxyURL),
				withoutCredentials(),
				withoutRetries())
			g.Expect(err).ToNot(HaveOccurred())
			g.Expect(client).ToNot(BeNil())

			ok, err := client.BucketExists(context.Background(), "podinfo")
			if tt.err != "" {
				g.Expect(err).To(MatchError(ContainSubstring(tt.err)))
				g.Expect(ok).To(BeFalse())
			} else {
				g.Expect(err).ToNot(HaveOccurred())
				g.Expect(ok).To(BeTrue())
			}
		})
	}
}

func TestValidateSecret(t *testing.T) {
	tests := []struct {
		name    string
		secret  *corev1.Secret
		wantErr bool
	}{
		{
			name: "valid UserManagedIdentity Secret",
			secret: &corev1.Secret{
				Data: map[string][]byte{
					clientIDField: []byte("some-client-id-"),
				},
			},
		},
		{
			name: "valid ServicePrincipal Certificate Secret",
			secret: &corev1.Secret{
				Data: map[string][]byte{
					tenantIDField:          []byte("some-tenant-id-"),
					clientIDField:          []byte("some-client-id-"),
					clientCertificateField: []byte("some-certificate"),
				},
			},
		},
		{
			name: "valid ServicePrincipal Secret",
			secret: &corev1.Secret{
				Data: map[string][]byte{
					tenantIDField:     []byte("some-tenant-id-"),
					clientIDField:     []byte("some-client-id-"),
					clientSecretField: []byte("some-client-secret-"),
				},
			},
		},
		{
			name: "valid SAS Key Secret",
			secret: &corev1.Secret{
				Data: map[string][]byte{
					sasKeyField: []byte("?spr=<some-sas-url"),
				},
			},
		},
		{
			name: "valid SharedKey Secret",
			secret: &corev1.Secret{
				Data: map[string][]byte{
					accountKeyField: []byte("some-account-key"),
				},
			},
		},
		{
			name: "valid AuthorityHost Secret",
			secret: &corev1.Secret{
				Data: map[string][]byte{
					authorityHostField: []byte("some.host.com"),
				},
			},
		},
		{
			name: "invalid ServicePrincipal Secret with missing ClientID and ClientSecret",
			secret: &corev1.Secret{
				Data: map[string][]byte{
					tenantIDField: []byte("some-tenant-id-"),
				},
			},
			wantErr: true,
		},
		{
			name:    "invalid empty secret",
			secret:  &corev1.Secret{},
			wantErr: true,
		},
		{
			name:    "invalid empty clientID",
			secret:  &corev1.Secret{Data: map[string][]byte{clientIDField: {}}},
			wantErr: true,
		},
		{
			name:    "invalid empty clientSecret",
			secret:  &corev1.Secret{Data: map[string][]byte{tenantIDField: []byte("some-tenant-id-"), clientIDField: []byte("some-client-id-"), clientSecretField: {}}},
			wantErr: true,
		},
		{
			name:    "invalid empty sasKey",
			secret:  &corev1.Secret{Data: map[string][]byte{sasKeyField: {}}},
			wantErr: true,
		},
		{
			name:   "valid nil secret",
			secret: nil,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)

			want := BeNil()
			if tt.wantErr {
				want = HaveOccurred()
			}
			g.Expect(ValidateSecret(tt.secret)).To(want)
		})
	}
}

func TestBlobClient_ObjectIsNotFound(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want bool
	}{
		{
			name: "StorageError with BlobNotFound code",
			err:  &azcore.ResponseError{ErrorCode: string(bloberror.BlobNotFound)},
			want: true,
		},
		{
			name: "StorageError with different code",
			err:  &azcore.ResponseError{ErrorCode: string(bloberror.InternalError)},
		},
		{
			name: "other error",
			err:  errors.New("an error"),
		},
		{
			name: "nil error",
			err:  nil,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)

			c := &BlobClient{}
			g.Expect(c.ObjectIsNotFound(tt.err)).To(Equal(tt.want))
		})
	}
}

func Test_extractAccountNameFromEndpoint(t *testing.T) {
	tests := []struct {
		name     string
		endpoint string
		want     string
		wantErr  bool
	}{
		{
			name:     "returns account name for endpoint",
			endpoint: "https://foo.blob.core.windows.net",
			want:     "foo",
		},
		{
			name:     "error for endpoint URL parse err",
			endpoint: "#http//foo.blob.core.windows.net",
			wantErr:  true,
		},
		{
			name:     "error for endpoint URL without subdomain",
			endpoint: "https://windows.net",
			wantErr:  true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			got, err := extractAccountNameFromEndpoint(tt.endpoint)
			g.Expect(err != nil).To(Equal(tt.wantErr))
			g.Expect(got).To(Equal(tt.want))
		})
	}
}

func Test_tokenCredentialFromSecret(t *testing.T) {
	tests := []struct {
		name    string
		secret  *corev1.Secret
		want    azcore.TokenCredential
		wantErr bool
	}{
		{
			name: "with ClientID field",
			secret: &corev1.Secret{
				Data: map[string][]byte{
					clientIDField: []byte("client-id"),
				},
			},
			want: &azidentity.ManagedIdentityCredential{},
		},
		{
			name: "with TenantID, ClientID and ClientCertificate fields",
			secret: &corev1.Secret{
				Data: map[string][]byte{
					clientIDField:          []byte("client-id"),
					tenantIDField:          []byte("tenant-id"),
					clientCertificateField: validTls(t),
				},
			},
			want: &azidentity.ClientCertificateCredential{},
		},
		{
			name: "with TenantID, ClientID and ClientSecret fields",
			secret: &corev1.Secret{
				Data: map[string][]byte{
					clientIDField:     []byte("client-id"),
					tenantIDField:     []byte("tenant-id"),
					clientSecretField: []byte("client-secret"),
				},
			},
			want: &azidentity.ClientSecretCredential{},
		},
		{
			name:   "empty secret",
			secret: &corev1.Secret{},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)

			got, err := tokenCredentialFromSecret(tt.secret)
			g.Expect(err != nil).To(Equal(tt.wantErr))
			if tt.want != nil {
				g.Expect(got).ToNot(BeNil())
				g.Expect(got).To(BeAssignableToTypeOf(tt.want))
				return
			}
			g.Expect(got).To(BeNil())
		})
	}
}

func Test_sharedCredentialFromSecret(t *testing.T) {
	var testKey = []byte("dGVzdA==")
	tests := []struct {
		name     string
		endpoint string
		secret   *corev1.Secret
		want     *azblob.SharedKeyCredential
		wantErr  bool
	}{
		{
			name:     "with AccountKey field",
			endpoint: "https://some.endpoint.com",
			secret: &corev1.Secret{
				Data: map[string][]byte{
					accountKeyField: testKey,
				},
			},
			want: &azblob.SharedKeyCredential{},
		},
		{
			name:     "invalid endpoint",
			endpoint: "#http//some.endpoint.com",
			secret: &corev1.Secret{
				Data: map[string][]byte{
					accountKeyField: testKey,
				},
			},
			wantErr: true,
		},
		{
			name:   "empty secret",
			secret: &corev1.Secret{},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)

			got, err := sharedCredentialFromSecret(tt.endpoint, tt.secret)
			g.Expect(err != nil).To(Equal(tt.wantErr))
			if tt.want != nil {
				g.Expect(got).ToNot(BeNil())
				g.Expect(got).To(BeAssignableToTypeOf(tt.want))
				return
			}
			g.Expect(got).To(BeNil())
		})
	}
}

func Test_sasTokenFromSecret(t *testing.T) {
	tests := []struct {
		name     string
		endpoint string
		secret   *corev1.Secret
		want     string
		wantErr  bool
	}{
		{
			name:     "Valid SAS Token",
			endpoint: "https://accountName.blob.windows.net",
			secret: &corev1.Secret{
				Data: map[string][]byte{
					sasKeyField: []byte("?sv=2020-08-0&ss=bfqt&srt=co&sp=rwdlacupitfx&se=2022-05-26T21:55:35Z&st=2022-05-26T13:55:35Z&spr=https&sig=JlHT"),
				},
			},
			want: "https://accountName.blob.windows.net?sv=2020-08-0&ss=bfqt&srt=co&sp=rwdlacupitfx&se=2022-05-26T21:55:35Z&st=2022-05-26T13:55:35Z&spr=https&sig=JlHT",
		},
		{
			name:     "Valid SAS Token without leading question mark",
			endpoint: "https://accountName.blob.windows.net",
			secret: &corev1.Secret{
				Data: map[string][]byte{
					sasKeyField: []byte("sv=2020-08-04&ss=bfqt&srt=co&sp=rwdl&se=2022-05-26T21:55:35Z&st=2022-05-26&spr=https&sig=JlHT"),
				},
			},
			want: "https://accountName.blob.windows.net?sv=2020-08-04&ss=bfqt&srt=co&sp=rwdl&se=2022-05-26T21:55:35Z&st=2022-05-26&spr=https&sig=JlHT",
		},
		{
			name:     "endpoint with query values",
			endpoint: "https://accountName.blob.windows.net?sv=2020-08-04",
			secret: &corev1.Secret{
				Data: map[string][]byte{
					sasKeyField: []byte("ss=bfqt&srt=co&sp=rwdl&se=2022-05-26T21:55:35Z&st=2022-05-26&spr=https&sig=JlHT"),
				},
			},
			want: "https://accountName.blob.windows.net?sv=2020-08-04&ss=bfqt&srt=co&sp=rwdl&se=2022-05-26T21:55:35Z&st=2022-05-26&spr=https&sig=JlHT",
		},
		{
			name:     "conflicting query values in token",
			endpoint: "https://accountName.blob.windows.net?sv=2020-08-04&ss=abcde",
			secret: &corev1.Secret{
				Data: map[string][]byte{
					sasKeyField: []byte("sv=2019-07-06&ss=bfqt&srt=co&sp=rwdl&se=2022-05-26T21:55:35Z&st=2022-05-26&spr=https&sig=JlHT"),
				},
			},
			want: "https://accountName.blob.windows.net?sv=2019-07-06&ss=bfqt&srt=co&sp=rwdl&se=2022-05-26T21:55:35Z&st=2022-05-26&spr=https&sig=JlHT",
		},
		{
			name: "invalid sas token",
			secret: &corev1.Secret{
				Data: map[string][]byte{
					sasKeyField: []byte("%##sssvecrpt"),
				},
			},
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)

			got, err := sasTokenFromSecret(tt.endpoint, tt.secret)
			g.Expect(err != nil).To(Equal(tt.wantErr))
			if tt.want != "" {
				ttValues, err := url.Parse(tt.want)
				g.Expect(err).To(BeNil())

				gotValues, err := url.Parse(got)
				g.Expect(err).To(BeNil())
				g.Expect(gotValues.Query()).To(Equal(ttValues.Query()))
				return
			}
			g.Expect(got).To(Equal(""))
		})
	}
}

func TestBlobClient_VisitObjects_Prefix(t *testing.T) {
	bucketName := "test-bucket"

	tests := []struct {
		name   string
		prefix string
	}{
		{
			name:   "with prefix",
			prefix: "subfolder/",
		},
		{
			name:   "without prefix",
			prefix: "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)

			// start mock bucket server
			bucketListener, bucketAddr, _ := testlistener.New(t)
			bucketEndpoint := fmt.Sprintf("http://%s", bucketAddr)
			bucketHandler := http.NewServeMux()
			bucketHandler.HandleFunc(fmt.Sprintf("GET /%s", bucketName), func(w http.ResponseWriter, r *http.Request) {
				q := r.URL.Query()
				g.Expect(q.Get("comp")).To(Equal("list"))
				g.Expect(q.Get("restype")).To(Equal("container"))

				// Assert the prefix query parameter.
				if tt.prefix != "" {
					g.Expect(q.Get("prefix")).To(Equal(tt.prefix))
				} else {
					g.Expect(q.Has("prefix")).To(BeFalse(), "prefix query parameter should not be set when prefix is empty")
				}

				resp := fmt.Sprintf(`<?xml version="1.0" encoding="utf-8"?>
<EnumerationResults ContainerName="%s/%s">
<Blobs>
  <Blob>
    <Name>%sfile.txt</Name>
    <Properties>
      <Etag>0x8D9B2A2A2A2A2A2</Etag>
    </Properties>
  </Blob>
</Blobs>
<NextMarker />
</EnumerationResults>`, bucketEndpoint, bucketName, tt.prefix)
				_, err := w.Write([]byte(resp))
				g.Expect(err).ToNot(HaveOccurred())
			})
			bucketServer := &http.Server{
				Addr:    bucketAddr,
				Handler: bucketHandler,
			}
			go bucketServer.Serve(bucketListener)
			defer bucketServer.Shutdown(context.Background())

			bucket := &sourcev1.Bucket{
				Spec: sourcev1.BucketSpec{
					Endpoint: bucketEndpoint,
				},
			}
			client, err := NewClient(t.Context(),
				bucket,
				withoutCredentials(),
				withoutRetries())
			g.Expect(err).ToNot(HaveOccurred())

			visited := map[string]string{}
			err = client.VisitObjects(t.Context(), bucketName, tt.prefix, func(path, etag string) error {
				visited[path] = etag
				return nil
			})
			g.Expect(err).ToNot(HaveOccurred())
			g.Expect(visited).To(Equal(map[string]string{
				tt.prefix + "file.txt": `"0x8D9B2A2A2A2A2A2"`,
			}))
		})
	}
}

// TestBlobClient_VisitObjects_EtagMatchesFGetObject verifies that the ETag
// returned when listing a blob equals the ETag returned when downloading the
// same blob. Azure returns the ETag unquoted in the List Blobs XML body and
// quoted in the Get Blob response header, while the Bucket reconciler compares
// the two values to decide whether the container changed. A mismatch makes the
// reconciler re-download the whole container on every reconcile.
func TestBlobClient_VisitObjects_EtagMatchesFGetObject(t *testing.T) {
	g := NewWithT(t)

	bucketName := "test-bucket"
	objectName := "file.txt"
	const rawEtag = "0x8D9B2A2A2A2A2A2"

	bucketListener, bucketAddr, _ := testlistener.New(t)
	bucketEndpoint := fmt.Sprintf("http://%s", bucketAddr)
	bucketHandler := http.NewServeMux()
	// List Blobs returns the ETag unquoted in the XML body.
	bucketHandler.HandleFunc(fmt.Sprintf("GET /%s", bucketName), func(w http.ResponseWriter, r *http.Request) {
		resp := fmt.Sprintf(`<?xml version="1.0" encoding="utf-8"?>
<EnumerationResults ContainerName="%s/%s">
<Blobs>
  <Blob>
    <Name>%s</Name>
    <Properties>
      <Etag>%s</Etag>
    </Properties>
  </Blob>
</Blobs>
<NextMarker />
</EnumerationResults>`, bucketEndpoint, bucketName, objectName, rawEtag)
		_, err := w.Write([]byte(resp))
		g.Expect(err).ToNot(HaveOccurred())
	})
	// Get Blob returns the ETag quoted in the response header.
	bucketHandler.HandleFunc(fmt.Sprintf("GET /%s/%s", bucketName, objectName), func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("ETag", fmt.Sprintf("%q", rawEtag))
		_, err := w.Write([]byte("file contents"))
		g.Expect(err).ToNot(HaveOccurred())
	})
	bucketServer := &http.Server{
		Addr:    bucketAddr,
		Handler: bucketHandler,
	}
	go bucketServer.Serve(bucketListener)
	defer bucketServer.Shutdown(context.Background())

	bucket := &sourcev1.Bucket{
		Spec: sourcev1.BucketSpec{
			Endpoint: bucketEndpoint,
		},
	}
	client, err := NewClient(t.Context(),
		bucket,
		withoutCredentials(),
		withoutRetries())
	g.Expect(err).ToNot(HaveOccurred())

	var listEtag string
	err = client.VisitObjects(t.Context(), bucketName, "", func(path, etag string) error {
		if path == objectName {
			listEtag = etag
		}
		return nil
	})
	g.Expect(err).ToNot(HaveOccurred())

	localPath := filepath.Join(t.TempDir(), objectName)
	downloadEtag, err := client.FGetObject(t.Context(), bucketName, objectName, localPath)
	g.Expect(err).ToNot(HaveOccurred())

	g.Expect(listEtag).To(Equal(`"` + rawEtag + `"`))
	g.Expect(downloadEtag).To(Equal(`"` + rawEtag + `"`))
	g.Expect(listEtag).To(Equal(downloadEtag))
}

func TestBlobClient_FGetObject_MissingEtag(t *testing.T) {
	g := NewWithT(t)

	bucketName := "test-bucket"
	objectName := "file.txt"

	// start mock bucket server which omits the ETag response header
	bucketListener, bucketAddr, _ := testlistener.New(t)
	bucketEndpoint := fmt.Sprintf("http://%s", bucketAddr)
	bucketHandler := http.NewServeMux()
	bucketHandler.HandleFunc(fmt.Sprintf("GET /%s/%s", bucketName, objectName), func(w http.ResponseWriter, r *http.Request) {
		_, err := w.Write([]byte("file contents"))
		g.Expect(err).ToNot(HaveOccurred())
	})
	bucketServer := &http.Server{
		Addr:    bucketAddr,
		Handler: bucketHandler,
	}
	go bucketServer.Serve(bucketListener)
	defer bucketServer.Shutdown(context.Background())

	bucket := &sourcev1.Bucket{
		Spec: sourcev1.BucketSpec{
			Endpoint: bucketEndpoint,
		},
	}
	client, err := NewClient(t.Context(),
		bucket,
		withoutCredentials(),
		withoutRetries())
	g.Expect(err).ToNot(HaveOccurred())

	localPath := filepath.Join(t.TempDir(), objectName)
	etag, err := client.FGetObject(t.Context(), bucketName, objectName, localPath)
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(etag).To(BeEmpty())
	g.Expect(os.ReadFile(localPath)).To(BeEquivalentTo("file contents"))
}

// A short response body makes io.Copy fail after some bytes are written.
// Closing that file succeeds, and the close must not replace the copy error.
func TestBlobClient_FGetObject_CopyError(t *testing.T) {
	g := NewWithT(t)

	bucketName := "test-bucket"
	objectName := "file.txt"

	bucketListener, bucketAddr, _ := testlistener.New(t)
	bucketEndpoint := fmt.Sprintf("http://%s", bucketAddr)
	bucketHandler := http.NewServeMux()
	bucketHandler.HandleFunc(fmt.Sprintf("GET /%s/%s", bucketName, objectName), func(w http.ResponseWriter, r *http.Request) {
		hj, ok := w.(http.Hijacker)
		g.Expect(ok).To(BeTrue())
		conn, bufrw, err := hj.Hijack()
		g.Expect(err).ToNot(HaveOccurred())
		_, err = bufrw.WriteString("HTTP/1.1 200 OK\r\nContent-Length: 64\r\nETag: \"abc\"\r\n\r\npartial")
		g.Expect(err).ToNot(HaveOccurred())
		g.Expect(bufrw.Flush()).To(Succeed())
		g.Expect(conn.Close()).To(Succeed())
	})
	bucketServer := &http.Server{
		Addr:    bucketAddr,
		Handler: bucketHandler,
	}
	go bucketServer.Serve(bucketListener)
	defer bucketServer.Shutdown(context.Background())

	bucket := &sourcev1.Bucket{
		Spec: sourcev1.BucketSpec{
			Endpoint: bucketEndpoint,
		},
	}
	client, err := NewClient(t.Context(),
		bucket,
		withoutCredentials(),
		withoutRetries())
	g.Expect(err).ToNot(HaveOccurred())

	localPath := filepath.Join(t.TempDir(), objectName)
	_, err = client.FGetObject(t.Context(), bucketName, objectName, localPath)
	g.Expect(err).To(HaveOccurred())
}

// The Get Blob response body must be closed so the connection can be reused.
func TestBlobClient_FGetObject_ClosesResponseBody(t *testing.T) {
	g := NewWithT(t)

	bucketName := "test-bucket"
	objectName := "file.txt"

	bucketListener, bucketAddr, _ := testlistener.New(t)
	bucketEndpoint := fmt.Sprintf("http://%s", bucketAddr)
	bucketHandler := http.NewServeMux()
	bucketHandler.HandleFunc(fmt.Sprintf("GET /%s/%s", bucketName, objectName), func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("ETag", `"abc"`)
		_, err := w.Write([]byte("file contents"))
		g.Expect(err).ToNot(HaveOccurred())
	})
	bucketServer := &http.Server{
		Addr:    bucketAddr,
		Handler: bucketHandler,
	}
	go bucketServer.Serve(bucketListener)
	defer bucketServer.Shutdown(context.Background())

	tracker := &bodyCloseTracker{base: http.DefaultTransport}
	clientOpts := &azblob.ClientOptions{}
	clientOpts.Transport = &http.Client{Transport: tracker}
	clientOpts.Retry.ShouldRetry = func(*http.Response, error) bool {
		return false
	}
	raw, err := azblob.NewClientWithNoCredential(bucketEndpoint, clientOpts)
	g.Expect(err).ToNot(HaveOccurred())
	client := &BlobClient{Client: raw}

	localPath := filepath.Join(t.TempDir(), objectName)
	etag, err := client.FGetObject(t.Context(), bucketName, objectName, localPath)
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(etag).To(Equal(`"abc"`))
	g.Expect(os.ReadFile(localPath)).To(BeEquivalentTo("file contents"))
	g.Expect(tracker.closed).To(BeTrue())
}

func TestBlobClient_VisitObjects_MissingFields(t *testing.T) {
	g := NewWithT(t)

	bucketName := "test-bucket"

	// start mock bucket server whose listing contains entries with
	// missing optional fields
	bucketListener, bucketAddr, _ := testlistener.New(t)
	bucketEndpoint := fmt.Sprintf("http://%s", bucketAddr)
	bucketHandler := http.NewServeMux()
	bucketHandler.HandleFunc(fmt.Sprintf("GET /%s", bucketName), func(w http.ResponseWriter, r *http.Request) {
		resp := fmt.Sprintf(`<?xml version="1.0" encoding="utf-8"?>
<EnumerationResults ContainerName="%s/%s">
<Blobs>
  <Blob>
    <Name>no-properties.txt</Name>
  </Blob>
  <Blob>
    <Name>no-etag.txt</Name>
    <Properties />
  </Blob>
  <Blob>
    <Properties>
      <Etag>0x8D9B2A2A2A2A2A2</Etag>
    </Properties>
  </Blob>
</Blobs>
<NextMarker />
</EnumerationResults>`, bucketEndpoint, bucketName)
		_, err := w.Write([]byte(resp))
		g.Expect(err).ToNot(HaveOccurred())
	})
	bucketServer := &http.Server{
		Addr:    bucketAddr,
		Handler: bucketHandler,
	}
	go bucketServer.Serve(bucketListener)
	defer bucketServer.Shutdown(context.Background())

	bucket := &sourcev1.Bucket{
		Spec: sourcev1.BucketSpec{
			Endpoint: bucketEndpoint,
		},
	}
	client, err := NewClient(t.Context(),
		bucket,
		withoutCredentials(),
		withoutRetries())
	g.Expect(err).ToNot(HaveOccurred())

	visited := map[string]string{}
	err = client.VisitObjects(t.Context(), bucketName, "", func(path, etag string) error {
		visited[path] = etag
		return nil
	})
	g.Expect(err).ToNot(HaveOccurred())
	// The nameless entry is skipped, entries without an etag are
	// visited with an empty etag.
	g.Expect(visited).To(Equal(map[string]string{
		"no-properties.txt": "",
		"no-etag.txt":       "",
	}))
}

func Test_chainCredentialWithSecret(t *testing.T) {
	g := NewWithT(t)

	got, err := chainCredentialWithSecret(t.Context(), nil)
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(got).To(BeAssignableToTypeOf(&azidentity.ChainedTokenCredential{}))
}

func Test_extractAccountNameFromEndpoint1(t *testing.T) {
	tests := []struct {
		name     string
		endpoint string
		want     string
		wantErr  string
	}{
		{
			name:     "valid URL",
			endpoint: endpointURL("foo"),
			want:     "foo",
		},
		{
			name:     "URL parse error",
			endpoint: " https://example.com",
			wantErr:  "first path segment in URL cannot contain colon",
		},
		{
			name:     "error on non subdomain",
			endpoint: "https://example.com",
			wantErr:  "expected 'example.com' to be a subdomain",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)

			got, err := extractAccountNameFromEndpoint(tt.endpoint)
			if tt.wantErr != "" {
				g.Expect(err.Error()).To(ContainSubstring(tt.wantErr))
				g.Expect(got).To(BeEmpty())
				return
			}
			g.Expect(err).To(BeNil())
			g.Expect(got).To(Equal(tt.want))
		})
	}
}

// bodyCloseTracker records whether the response body from a blob
// download was closed.
type bodyCloseTracker struct {
	base   http.RoundTripper
	closed bool
}

func (b *bodyCloseTracker) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := b.base.RoundTrip(req)
	if err != nil || resp == nil || resp.Body == nil {
		return resp, err
	}
	resp.Body = &closeNotifier{ReadCloser: resp.Body, onClose: func() { b.closed = true }}
	return resp, nil
}

type closeNotifier struct {
	io.ReadCloser
	onClose func()
}

func (c *closeNotifier) Close() error {
	c.onClose()
	return c.ReadCloser.Close()
}

func endpointURL(accountName string) string {
	return fmt.Sprintf("https://%s.blob.core.windows.net", accountName)
}

func validTls(t *testing.T) []byte {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal("Private key cannot be created.", err.Error())
	}

	out := bytes.NewBuffer(nil)

	var privateKey = &pem.Block{
		Type:  "PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(key),
	}
	if err = pem.Encode(out, privateKey); err != nil {
		t.Fatal("Private key cannot be PEM encoded.", err.Error())
	}

	certTemplate := x509.Certificate{
		SerialNumber: big.NewInt(1337),
	}
	cert, err := x509.CreateCertificate(rand.Reader, &certTemplate, &certTemplate, &key.PublicKey, key)
	if err != nil {
		t.Fatal("Certificate cannot be created.", err.Error())
	}
	var certificate = &pem.Block{
		Type:  "CERTIFICATE",
		Bytes: cert,
	}
	if err = pem.Encode(out, certificate); err != nil {
		t.Fatal("Certificate cannot be PEM encoded.", err.Error())
	}

	return out.Bytes()
}
