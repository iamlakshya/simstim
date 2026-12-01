package sigstore

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"

	protobundle "github.com/sigstore/protobuf-specs/gen/pb-go/bundle/v1"
	protocommon "github.com/sigstore/protobuf-specs/gen/pb-go/common/v1"
	protorekor "github.com/sigstore/protobuf-specs/gen/pb-go/rekor/v1"
	"github.com/sigstore/sigstore-go/pkg/bundle"
)

// LegacyCosignSignature holds one simple-signing layer and its annotations
// fetched from a legacy sha256-<hex>.sig manifest.
type LegacyCosignSignature struct {
	Payload              []byte
	PayloadDigestHex     string
	SignatureB64         string
	CertPEM              string
	ChainPEM             string
	BundleJSON           string
	RFC3161TimestampJSON string
}

type simpleSigningPayload struct {
	Critical struct {
		Image struct {
			DockerManifestDigest string `json:"docker-manifest-digest"`
		} `json:"image"`
		Type string `json:"type"`
	} `json:"critical"`
}

func checkSimpleSigningPayload(payload []byte, declaredHex, wantDigest string) error {
	if len(payload) == 0 {
		return &ImageSignatureError{Kind: SigErrInvalid, Detail: "legacy signature payload is empty"}
	}
	sum := sha256.Sum256(payload)
	gotHex := hex.EncodeToString(sum[:])
	if declaredHex != "" && !strings.EqualFold(gotHex, declaredHex) {
		return &ImageSignatureError{
			Kind:   SigErrInvalid,
			Detail: fmt.Sprintf("legacy signature layer digest %s does not match payload sha256 %s", declaredHex, gotHex),
		}
	}
	var ss simpleSigningPayload
	if err := json.Unmarshal(payload, &ss); err != nil {
		return &ImageSignatureError{Kind: SigErrInvalid, Detail: "could not parse simple-signing payload", Err: err}
	}
	switch ss.Critical.Type {
	case "cosign container image signature", "atomic container signature":
	default:
		return &ImageSignatureError{
			Kind:   SigErrInvalid,
			Detail: fmt.Sprintf("unexpected simple-signing type %q", ss.Critical.Type),
		}
	}
	if !strings.EqualFold(strings.TrimSpace(ss.Critical.Image.DockerManifestDigest), wantDigest) {
		return &ImageSignatureError{
			Kind:   SigErrInvalid,
			Detail: fmt.Sprintf("signed payload names %q, not %s", ss.Critical.Image.DockerManifestDigest, wantDigest),
		}
	}
	return nil
}

func buildLegacyBundle(sig LegacyCosignSignature) (*bundle.Bundle, error) {
	certs, err := parsePEMCertChain(sig.CertPEM, sig.ChainPEM)
	if err != nil {
		return nil, err
	}
	tlogEntries, err := parseLegacyRekorBundle(sig.BundleJSON)
	if err != nil {
		return nil, err
	}
	tsData, err := parseLegacyTimestamp(sig.RFC3161TimestampJSON)
	if err != nil {
		return nil, err
	}
	rawSig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(sig.SignatureB64))
	if err != nil {
		return nil, fmt.Errorf("decode legacy signature: %w", err)
	}
	if len(rawSig) == 0 {
		return nil, errors.New("legacy signature is empty")
	}
	sum := sha256.Sum256(sig.Payload)

	mt, err := bundle.MediaTypeString("0.1")
	if err != nil {
		return nil, fmt.Errorf("bundle media type: %w", err)
	}
	pb := &protobundle.Bundle{
		MediaType: mt,
		VerificationMaterial: &protobundle.VerificationMaterial{
			Content: &protobundle.VerificationMaterial_X509CertificateChain{
				X509CertificateChain: &protocommon.X509CertificateChain{Certificates: certs},
			},
			TlogEntries:               tlogEntries,
			TimestampVerificationData: tsData,
		},
		Content: &protobundle.Bundle_MessageSignature{
			MessageSignature: &protocommon.MessageSignature{
				MessageDigest: &protocommon.HashOutput{
					Algorithm: protocommon.HashAlgorithm_SHA2_256,
					Digest:    sum[:],
				},
				Signature: rawSig,
			},
		},
	}
	b, err := bundle.NewBundle(pb)
	if err != nil {
		return nil, fmt.Errorf("construct legacy Sigstore bundle: %w", err)
	}
	return b, nil
}

func parsePEMCertChain(certPEM, chainPEM string) ([]*protocommon.X509Certificate, error) {
	block, _ := pem.Decode([]byte(certPEM))
	if block == nil || block.Type != "CERTIFICATE" || len(block.Bytes) == 0 {
		return nil, errors.New("legacy signature is missing a PEM certificate")
	}
	certs := []*protocommon.X509Certificate{{RawBytes: block.Bytes}}
	rest := []byte(chainPEM)
	for len(rest) > 0 {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			break
		}
		if blk.Type == "CERTIFICATE" && len(blk.Bytes) > 0 {
			certs = append(certs, &protocommon.X509Certificate{RawBytes: blk.Bytes})
		}
	}
	return certs, nil
}

type legacyRekorBundle struct {
	SignedEntryTimestamp string `json:"SignedEntryTimestamp"`
	Payload              struct {
		Body           string `json:"body"`
		IntegratedTime int64  `json:"integratedTime"`
		LogIndex       int64  `json:"logIndex"`
		LogID          string `json:"logID"`
	} `json:"Payload"`
}

func parseLegacyRekorBundle(raw string) ([]*protorekor.TransparencyLogEntry, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	var lb legacyRekorBundle
	if err := json.Unmarshal([]byte(raw), &lb); err != nil {
		return nil, fmt.Errorf("parse legacy Rekor bundle annotation: %w", err)
	}
	logID, err := hex.DecodeString(strings.TrimSpace(lb.Payload.LogID))
	if err != nil || len(logID) == 0 {
		return nil, errors.New("invalid logID in legacy Rekor bundle")
	}
	bodyBytes, err := base64.StdEncoding.DecodeString(strings.TrimSpace(lb.Payload.Body))
	if err != nil || len(bodyBytes) == 0 {
		return nil, errors.New("invalid body in legacy Rekor bundle")
	}
	var meta struct {
		APIVersion string `json:"apiVersion"`
		Kind       string `json:"kind"`
	}
	if err := json.Unmarshal(bodyBytes, &meta); err != nil || meta.Kind == "" || meta.APIVersion == "" {
		return nil, errors.New("invalid Rekor entry body in legacy bundle")
	}
	tle := &protorekor.TransparencyLogEntry{
		LogIndex:          lb.Payload.LogIndex,
		LogId:             &protocommon.LogId{KeyId: logID},
		KindVersion:       &protorekor.KindVersion{Kind: meta.Kind, Version: meta.APIVersion},
		IntegratedTime:    lb.Payload.IntegratedTime,
		CanonicalizedBody: bodyBytes,
	}
	if setStr := strings.TrimSpace(lb.SignedEntryTimestamp); setStr != "" {
		setBytes, err := base64.StdEncoding.DecodeString(setStr)
		if err != nil {
			return nil, fmt.Errorf("decode SignedEntryTimestamp: %w", err)
		}
		tle.InclusionPromise = &protorekor.InclusionPromise{SignedEntryTimestamp: setBytes}
	}
	return []*protorekor.TransparencyLogEntry{tle}, nil
}

func parseLegacyTimestamp(raw string) (*protobundle.TimestampVerificationData, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	var kv map[string]string
	if err := json.Unmarshal([]byte(raw), &kv); err != nil {
		return nil, fmt.Errorf("parse legacy RFC3161 timestamp annotation: %w", err)
	}
	b64 := strings.TrimSpace(kv["SignedRFC3161Timestamp"])
	if b64 == "" {
		return nil, nil
	}
	der, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return nil, fmt.Errorf("decode SignedRFC3161Timestamp: %w", err)
	}
	return &protobundle.TimestampVerificationData{
		Rfc3161Timestamps: []*protocommon.RFC3161SignedTimestamp{{SignedTimestamp: der}},
	}, nil
}
