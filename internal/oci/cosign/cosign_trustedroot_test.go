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

package cosign

import (
	"bytes"
	"context"
	"testing"

	. "github.com/onsi/gomega"
	"github.com/sigstore/cosign/v3/pkg/cosign"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/testing/ca"
	"github.com/sigstore/sigstore-go/pkg/verify"
)

const (
	testIdentity = "https://signer.example.com/ci"
	testIssuer   = "https://issuer.example.com"
)

// privatePKITrustedRoot returns a trusted_root.json for a private PKI that
// timestamps signatures with an RFC 3161 TSA and runs no transparency or
// certificate transparency log: only the virtual Sigstore's certificate
// authority and timestamp authority are included.
func privatePKITrustedRoot(t *testing.T, vs *ca.VirtualSigstore, withTSA bool) []byte {
	t.Helper()

	var tsas []root.TimestampingAuthority
	if withTSA {
		tsas = vs.TimestampingAuthorities()
	}

	tr, err := root.NewTrustedRoot(root.TrustedRootMediaType01,
		vs.FulcioCertificateAuthorities(), nil, tsas, nil)
	if err != nil {
		t.Fatalf("building trusted root: %v", err)
	}

	data, err := tr.MarshalJSON()
	if err != nil {
		t.Fatalf("marshalling trusted root: %v", err)
	}
	return data
}

func TestNewCosignVerifierWithTrustedRootWithoutTlog(t *testing.T) {
	ctx := context.Background()

	vs, err := ca.NewVirtualSigstore()
	if err != nil {
		t.Fatalf("creating virtual sigstore: %v", err)
	}

	identities := []cosign.Identity{{Subject: testIdentity, Issuer: testIssuer}}

	t.Run("configures TSA verification and skips the tlog", func(t *testing.T) {
		g := NewWithT(t)

		verifier, err := NewCosignVerifierFactory().NewCosignVerifier(ctx,
			WithTrustedRoot(privatePKITrustedRoot(t, vs, true)),
			WithIdentities(identities),
		)
		g.Expect(err).NotTo(HaveOccurred())
		g.Expect(verifier.opts.TrustedMaterial).NotTo(BeNil())
		g.Expect(verifier.opts.RekorClient).To(BeNil())
		g.Expect(verifier.opts.IgnoreTlog).To(BeTrue())
		g.Expect(verifier.opts.UseSignedTimestamps).To(BeTrue())
		g.Expect(verifier.opts.IgnoreSCT).To(BeTrue())
	})

	t.Run("verifies a TSA-timestamped signature", func(t *testing.T) {
		g := NewWithT(t)

		verifier, err := NewCosignVerifierFactory().NewCosignVerifier(ctx,
			WithTrustedRoot(privatePKITrustedRoot(t, vs, true)),
			WithIdentities(identities),
		)
		g.Expect(err).NotTo(HaveOccurred())

		artifact := []byte("flux artifact")
		entity, err := vs.Sign(testIdentity, testIssuer, artifact)
		g.Expect(err).NotTo(HaveOccurred())

		_, err = cosign.VerifyNewBundle(ctx, verifier.opts,
			verify.WithArtifact(bytes.NewReader(artifact)), entity)
		g.Expect(err).NotTo(HaveOccurred())

		_, err = cosign.VerifyNewBundle(ctx, verifier.opts,
			verify.WithArtifact(bytes.NewReader([]byte("tampered artifact"))), entity)
		g.Expect(err).To(HaveOccurred())
	})

	t.Run("rejects a signature from an untrusted identity", func(t *testing.T) {
		g := NewWithT(t)

		verifier, err := NewCosignVerifierFactory().NewCosignVerifier(ctx,
			WithTrustedRoot(privatePKITrustedRoot(t, vs, true)),
			WithIdentities(identities),
		)
		g.Expect(err).NotTo(HaveOccurred())

		artifact := []byte("flux artifact")
		entity, err := vs.Sign("https://someone-else.example.com", testIssuer, artifact)
		g.Expect(err).NotTo(HaveOccurred())

		_, err = cosign.VerifyNewBundle(ctx, verifier.opts,
			verify.WithArtifact(bytes.NewReader(artifact)), entity)
		g.Expect(err).To(HaveOccurred())
	})

	t.Run("rejects a trusted root with neither a tlog nor a TSA", func(t *testing.T) {
		g := NewWithT(t)

		_, err := NewCosignVerifierFactory().NewCosignVerifier(ctx,
			WithTrustedRoot(privatePKITrustedRoot(t, vs, false)),
			WithIdentities(identities),
		)
		g.Expect(err).To(HaveOccurred())
		g.Expect(err.Error()).To(ContainSubstring("at least one transparency log or timestamp authority"))
	})
}
