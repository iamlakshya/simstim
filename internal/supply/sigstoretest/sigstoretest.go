// Package sigstoretest builds ephemeral offline Sigstore authorities, trusted
// root files, OCI 1.1 bundles and legacy cosign signatures for unit tests.
package sigstoretest

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	in_toto "github.com/in-toto/attestation/go/v1"
	protobundle "github.com/sigstore/protobuf-specs/gen/pb-go/bundle/v1"
	protocommon "github.com/sigstore/protobuf-specs/gen/pb-go/common/v1"
	protodsse "github.com/sigstore/protobuf-specs/gen/pb-go/dsse"
	protorekor "github.com/sigstore/protobuf-specs/gen/pb-go/rekor/v1"
	prototrustroot "github.com/sigstore/protobuf-specs/gen/pb-go/trustroot/v1"
	"github.com/sigstore/sigstore-go/pkg/bundle"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/testing/ca"
	"github.com/sigstore/sigstore-go/pkg/tlog"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/structpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/iamlakshya/simstim/internal/supply/sigstore"
)

// Authority is an ephemeral offline Sigstore instance (Fulcio CA + Rekor + TSA)
// paired with a serialized trusted_root.json file on disk.
type Authority struct {
	VS              *ca.VirtualSigstore
	TrustedRootJSON []byte
	TrustedRootPath string
}

// NewAuthority generates an ephemeral Sigstore authority and writes its
// trusted_root.json inside t.TempDir().
func NewAuthority(t *testing.T) *Authority {
	t.Helper()
	vs, err := ca.NewVirtualSigstore()
	if err != nil {
		t.Fatalf("NewVirtualSigstore: %v", err)
	}
	raw, err := marshalTrustedRoot(vs)
	if err != nil {
		t.Fatalf("marshalTrustedRoot: %v", err)
	}
	trPath := filepath.Join(t.TempDir(), "trusted_root.json")
	if err := os.WriteFile(trPath, raw, 0o600); err != nil {
		t.Fatalf("write trusted_root.json: %v", err)
	}
	return &Authority{
		VS:              vs,
		TrustedRootJSON: raw,
		TrustedRootPath: trPath,
	}
}

// SignBundleV03 generates a cosign v3 Sigstore v0.3 DSSE in-toto bundle with a
// Rekor inclusion proof and RFC 3161 timestamp for digest ("sha256:<hex>").
func (a *Authority) SignBundleV03(t *testing.T, identity, issuer, digest string) []byte {
	t.Helper()
	return a.SignBundleWithPredicate(t, identity, issuer, digest, sigstore.CosignSignPredicateType)
}

// SignBundleWithPredicate generates a v0.3 DSSE in-toto bundle with a custom
// predicateType for digest ("sha256:<hex>").
func (a *Authority) SignBundleWithPredicate(t *testing.T, identity, issuer, digest, predicateType string) []byte {
	t.Helper()
	stmtJSON := buildInTotoStatement(t, digest, predicateType)
	ent, err := a.VS.AttestAtTime(identity, issuer, stmtJSON, time.Now().Add(5*time.Minute), true)
	if err != nil {
		t.Fatalf("VirtualSigstore.AttestAtTime: %v", err)
	}
	return a.entityToBundleV03(t, ent)
}

// SignBundleV03RekorV2 generates a cosign v3 Sigstore v0.3 DSSE bundle backed
// by a Rekor v2 tiled hashedrekord inclusion proof and RFC 3161 timestamp.
func (a *Authority) SignBundleV03RekorV2(t *testing.T, identity, issuer, digest string) []byte {
	t.Helper()
	stmtJSON := buildInTotoStatement(t, digest, sigstore.CosignSignPredicateType)
	ent, err := a.VS.AttestHashedRekordV2(identity, issuer, stmtJSON)
	if err != nil {
		t.Fatalf("VirtualSigstore.AttestHashedRekordV2: %v", err)
	}
	return a.entityToBundleV03(t, ent)
}

// SignLegacy generates a legacy cosign simple-signing payload, certificate,
// Rekor SET bundle annotation and RFC 3161 timestamp for digest ("sha256:<hex>").
func (a *Authority) SignLegacy(t *testing.T, identity, issuer, dockerRef, digest string) sigstore.LegacyCosignSignature {
	t.Helper()
	payloadObj := map[string]any{
		"critical": map[string]any{
			"identity": map[string]any{"docker-reference": dockerRef},
			"image":    map[string]any{"docker-manifest-digest": digest},
			"type":     "cosign container image signature",
		},
		"optional": map[string]any{},
	}
	payload, err := json.Marshal(payloadObj)
	if err != nil {
		t.Fatalf("marshal simple-signing payload: %v", err)
	}
	ent, err := a.VS.SignWithVersion(identity, issuer, payload, "v0.1")
	if err != nil {
		t.Fatalf("VirtualSigstore.SignWithVersion: %v", err)
	}
	vc, err := ent.VerificationContent()
	if err != nil {
		t.Fatalf("VerificationContent: %v", err)
	}
	leaf := vc.Certificate()
	certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw}))

	sc, err := ent.SignatureContent()
	if err != nil {
		t.Fatalf("SignatureContent: %v", err)
	}
	entries, err := ent.TlogEntries()
	if err != nil || len(entries) == 0 {
		t.Fatalf("TlogEntries: %v (len=%d)", err, len(entries))
	}
	tle := entries[0].TransparencyLogEntry()
	bodyB64 := base64.StdEncoding.EncodeToString(tle.GetCanonicalizedBody())
	logIDHex := hex.EncodeToString(tle.GetLogId().GetKeyId())
	setBytes, err := a.VS.RekorSignPayload(tlog.RekorPayload{
		Body:           bodyB64,
		IntegratedTime: tle.GetIntegratedTime(),
		LogIndex:       tle.GetLogIndex(),
		LogID:          logIDHex,
	})
	if err != nil {
		t.Fatalf("RekorSignPayload: %v", err)
	}
	rekorBundleObj := map[string]any{
		"SignedEntryTimestamp": base64.StdEncoding.EncodeToString(setBytes),
		"Payload": map[string]any{
			"body":           bodyB64,
			"integratedTime": tle.GetIntegratedTime(),
			"logIndex":       tle.GetLogIndex(),
			"logID":          logIDHex,
		},
	}
	rekorBundleJSON, err := json.Marshal(rekorBundleObj)
	if err != nil {
		t.Fatalf("marshal legacy rekor bundle: %v", err)
	}

	tsJSON := ""
	if tsList, err := ent.Timestamps(); err == nil && len(tsList) > 0 {
		rawTS, err := json.Marshal(map[string]string{
			"SignedRFC3161Timestamp": base64.StdEncoding.EncodeToString(tsList[0]),
		})
		if err != nil {
			t.Fatalf("marshal legacy timestamp: %v", err)
		}
		tsJSON = string(rawTS)
	}

	sum := sha256.Sum256(payload)
	return sigstore.LegacyCosignSignature{
		Payload:              payload,
		PayloadDigestHex:     hex.EncodeToString(sum[:]),
		SignatureB64:         base64.StdEncoding.EncodeToString(sc.Signature()),
		CertPEM:              certPEM,
		BundleJSON:           string(rekorBundleJSON),
		RFC3161TimestampJSON: tsJSON,
	}
}

func buildInTotoStatement(t *testing.T, digest, predicateType string) []byte {
	t.Helper()
	hexPart, ok := strings.CutPrefix(digest, "sha256:")
	if !ok {
		t.Fatalf("expected sha256 digest, got %q", digest)
	}
	stmt := &in_toto.Statement{
		Type: in_toto.StatementTypeUri,
		Subject: []*in_toto.ResourceDescriptor{
			{Digest: map[string]string{"sha256": hexPart}},
		},
		PredicateType: predicateType,
		Predicate:     &structpb.Struct{},
	}
	b, err := protojson.Marshal(stmt)
	if err != nil {
		t.Fatalf("marshal in-toto statement: %v", err)
	}
	return b
}

func (a *Authority) entityToBundleV03(t *testing.T, ent *ca.TestEntity) []byte {
	t.Helper()
	vc, err := ent.VerificationContent()
	if err != nil {
		t.Fatalf("VerificationContent: %v", err)
	}
	sc, err := ent.SignatureContent()
	if err != nil {
		t.Fatalf("SignatureContent: %v", err)
	}
	rawEnv := sc.EnvelopeContent().RawEnvelope()
	payload, err := base64.StdEncoding.DecodeString(rawEnv.Payload)
	if err != nil {
		t.Fatalf("decode envelope payload: %v", err)
	}
	sigs := make([]*protodsse.Signature, len(rawEnv.Signatures))
	for i, s := range rawEnv.Signatures {
		rawSig, serr := base64.StdEncoding.DecodeString(s.Sig)
		if serr != nil {
			t.Fatalf("decode envelope signature: %v", serr)
		}
		sigs[i] = &protodsse.Signature{Keyid: s.KeyID, Sig: rawSig}
	}
	tlogEntries, err := ent.TlogEntries()
	if err != nil {
		t.Fatalf("TlogEntries: %v", err)
	}
	pbTlogs := make([]*protorekor.TransparencyLogEntry, len(tlogEntries))
	for i, e := range tlogEntries {
		tle := e.TransparencyLogEntry()
		copied := &protorekor.TransparencyLogEntry{
			LogIndex:          tle.GetLogIndex(),
			LogId:             tle.GetLogId(),
			KindVersion:       tle.GetKindVersion(),
			IntegratedTime:    tle.GetIntegratedTime(),
			InclusionPromise:  tle.GetInclusionPromise(),
			InclusionProof:    tle.GetInclusionProof(),
			CanonicalizedBody: tle.GetCanonicalizedBody(),
		}
		if copied.KindVersion == nil {
			var meta struct {
				Kind       string `json:"kind"`
				APIVersion string `json:"apiVersion"`
			}
			if err := json.Unmarshal(copied.CanonicalizedBody, &meta); err != nil {
				t.Fatalf("parse tlog canonicalized body: %v", err)
			}
			copied.KindVersion = &protorekor.KindVersion{
				Kind:    meta.Kind,
				Version: meta.APIVersion,
			}
		}
		if copied.InclusionPromise == nil && e.HasInclusionPromise() && !e.IsRekorV2() {
			setBytes, serr := a.VS.RekorSignPayload(tlog.RekorPayload{
				Body:           base64.StdEncoding.EncodeToString(copied.CanonicalizedBody),
				IntegratedTime: copied.IntegratedTime,
				LogIndex:       copied.LogIndex,
				LogID:          hex.EncodeToString(copied.LogId.GetKeyId()),
			})
			if serr != nil {
				t.Fatalf("RekorSignPayload: %v", serr)
			}
			copied.InclusionPromise = &protorekor.InclusionPromise{
				SignedEntryTimestamp: setBytes,
			}
		}
		pbTlogs[i] = copied
	}
	tsList, err := ent.Timestamps()
	if err != nil {
		t.Fatalf("Timestamps: %v", err)
	}
	pbTS := make([]*protocommon.RFC3161SignedTimestamp, len(tsList))
	for i, ts := range tsList {
		pbTS[i] = &protocommon.RFC3161SignedTimestamp{SignedTimestamp: ts}
	}
	mt, err := bundle.MediaTypeString("0.3")
	if err != nil {
		t.Fatalf("MediaTypeString: %v", err)
	}
	pb := &protobundle.Bundle{
		MediaType: mt,
		VerificationMaterial: &protobundle.VerificationMaterial{
			Content: &protobundle.VerificationMaterial_Certificate{
				Certificate: &protocommon.X509Certificate{RawBytes: vc.Certificate().Raw},
			},
			TlogEntries: pbTlogs,
			TimestampVerificationData: &protobundle.TimestampVerificationData{
				Rfc3161Timestamps: pbTS,
			},
		},
		Content: &protobundle.Bundle_DsseEnvelope{
			DsseEnvelope: &protodsse.Envelope{
				Payload:     payload,
				PayloadType: rawEnv.PayloadType,
				Signatures:  sigs,
			},
		},
	}
	b, err := bundle.NewBundle(pb)
	if err != nil {
		t.Fatalf("bundle.NewBundle: %v", err)
	}
	raw, err := b.MarshalJSON()
	if err != nil {
		t.Fatalf("bundle.MarshalJSON: %v", err)
	}
	return raw
}

func marshalTrustedRoot(vs *ca.VirtualSigstore) ([]byte, error) {
	pb := &prototrustroot.TrustedRoot{
		MediaType: root.TrustedRootMediaType01,
	}
	for _, fcaIface := range vs.FulcioCertificateAuthorities() {
		fca := fcaIface.(*root.FulcioCertificateAuthority)
		chain := make([]*protocommon.X509Certificate, 0, len(fca.Intermediates)+1)
		for _, ic := range fca.Intermediates {
			chain = append(chain, &protocommon.X509Certificate{RawBytes: ic.Raw})
		}
		chain = append(chain, &protocommon.X509Certificate{RawBytes: fca.Root.Raw})
		pb.CertificateAuthorities = append(pb.CertificateAuthorities, &prototrustroot.CertificateAuthority{
			Uri:       fca.URI,
			CertChain: &protocommon.X509CertificateChain{Certificates: chain},
			ValidFor: &protocommon.TimeRange{
				Start: timestamppb.New(fca.ValidityPeriodStart),
				End:   timestamppb.New(fca.ValidityPeriodEnd),
			},
		})
	}
	for _, tsaIface := range vs.TimestampingAuthorities() {
		tsa := tsaIface.(*root.SigstoreTimestampingAuthority)
		chain := make([]*protocommon.X509Certificate, 0, len(tsa.Intermediates)+2)
		if tsa.Leaf != nil {
			chain = append(chain, &protocommon.X509Certificate{RawBytes: tsa.Leaf.Raw})
		}
		for _, ic := range tsa.Intermediates {
			chain = append(chain, &protocommon.X509Certificate{RawBytes: ic.Raw})
		}
		chain = append(chain, &protocommon.X509Certificate{RawBytes: tsa.Root.Raw})
		pb.TimestampAuthorities = append(pb.TimestampAuthorities, &prototrustroot.CertificateAuthority{
			Uri:       tsa.URI,
			CertChain: &protocommon.X509CertificateChain{Certificates: chain},
			ValidFor: &protocommon.TimeRange{
				Start: timestamppb.New(tsa.ValidityPeriodStart),
				End:   timestamppb.New(tsa.ValidityPeriodEnd),
			},
		})
	}
	for keyHex, tl := range vs.RekorLogs() {
		pubBytes, err := x509.MarshalPKIXPublicKey(tl.PublicKey)
		if err != nil {
			return nil, err
		}
		keyID, err := hex.DecodeString(keyHex)
		if err != nil {
			return nil, err
		}
		pb.Tlogs = append(pb.Tlogs, &prototrustroot.TransparencyLogInstance{
			BaseUrl:       tl.BaseURL,
			HashAlgorithm: protocommon.HashAlgorithm_SHA2_256,
			PublicKey: &protocommon.PublicKey{
				RawBytes:   pubBytes,
				KeyDetails: protocommon.PublicKeyDetails_PKIX_ECDSA_P256_SHA_256,
				ValidFor: &protocommon.TimeRange{
					Start: timestamppb.New(tl.ValidityPeriodStart),
					End:   timestamppb.New(tl.ValidityPeriodEnd),
				},
			},
			LogId: &protocommon.LogId{KeyId: keyID},
		})
	}
	return protojson.Marshal(pb)
}
