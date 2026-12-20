package pkix

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"

	mldsax509 "filippo.io/mldsa/x509"
)

// Encodings of the key derived from the seed 00 01 .. 1f. They must not move
// with the ML-DSA implementation or the build (default, GOFIPS140=v1.0.0):
// stored seeds, issued certificates and CSRs depend on them.
func TestMLDSAEncodingsArePinned(t *testing.T) {
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = byte(i)
	}
	want := map[Algorithm][2]string{
		MLDSA44: {"837832708c5236d951581f1fddf2b79991b3424a0486d16da1ddad0fd69701be", "c823cb6a31172daa8af670a22c0f049af972bf1cb39a4a95971aa8c0c659dff4"},
		MLDSA65: {"b8b62131bfbe84433efb2273d7f5b87f7a22854a2cfd366fc2aead86d837c52d", "af965903772933b6acc59764f335fcad9b5c61cdab2b368eabf224e7c29e31ac"},
		MLDSA87: {"07e57c4f14dbad1267f621ec3777b4e2e6c4fbc4c22fbb87510ff8e0b3c6a642", "72cc4260a8d3d7622801ea98636123866d00e236d5f77221039c862325e02754"},
	}
	for alg, w := range want {
		key, err := NewMLDSAPrivateKey(alg, seed)
		if err != nil {
			t.Fatalf("%s: %v", alg, err)
		}
		spki, err := MarshalPublicKey(key.Public())
		if err != nil {
			t.Fatalf("%s: SPKI: %v", alg, err)
		}
		pkcs8, err := mldsax509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			t.Fatalf("%s: PKCS#8: %v", alg, err)
		}
		if got := sum(spki); got != w[0] {
			t.Errorf("%s: SPKI SHA-256 = %s, want %s", alg, got, w[0])
		}
		if got := sum(pkcs8); got != w[1] {
			t.Errorf("%s: PKCS#8 SHA-256 = %s, want %s", alg, got, w[1])
		}
	}
}

func sum(b []byte) string {
	d := sha256.Sum256(b)
	return hex.EncodeToString(d[:])
}

// A signature must be refused when the key's parameter set is not the one the
// algorithm names, even though the signature is valid for the key (RFC 9881).
func TestMLDSAVerifyRefusesParameterSetMismatch(t *testing.T) {
	key, err := GenerateKey(MLDSA87)
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("to be signed")
	sig, err := signTBS(key, MLDSA87, msg)
	if err != nil {
		t.Fatal(err)
	}
	if err := verifySignature(key.Public(), MLDSA87, msg, sig); err != nil {
		t.Fatalf("matching parameter set: %v", err)
	}
	for _, alg := range []Algorithm{MLDSA44, MLDSA65} {
		if err := verifySignature(key.Public(), alg, msg, sig); err == nil {
			t.Errorf("ML-DSA-87 key accepted under %q", alg)
		}
	}
}

// The same holds for composites: the key's profile must be the one the
// algorithm names.
func TestCompositeVerifyRefusesProfileMismatch(t *testing.T) {
	key, err := GenerateKey(CompositeMLDSA65ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("to be signed")
	sig, err := signTBS(key, CompositeMLDSA65ECDSAP256, msg)
	if err != nil {
		t.Fatal(err)
	}
	if err := verifySignature(key.Public(), CompositeMLDSA65ECDSAP256, msg, sig); err != nil {
		t.Fatalf("matching profile: %v", err)
	}
	if err := verifySignature(key.Public(), CompositeMLDSA44Ed25519, msg, sig); err == nil {
		t.Errorf("%s key accepted under %q", CompositeMLDSA65ECDSAP256, CompositeMLDSA44Ed25519)
	}
}
