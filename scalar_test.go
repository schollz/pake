package pake

import (
	"bytes"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"io"
	"math/big"
	"testing"

	"github.com/tscholl2/siec"
)

func scalarOrder(t *testing.T, curve EllipticCurve) *big.Int {
	t.Helper()
	switch c := curve.(type) {
	case elliptic.Curve:
		return c.Params().N
	case *siec.SIEC255Params:
		return c.Params().N
	default:
		t.Fatal("expected a Weierstrass curve")
		return nil
	}
}

func TestRandomSecretRejectsZeroAndOrder(t *testing.T) {
	for _, name := range []string{"p256", "p384", "p521", "siec"} {
		t.Run(name, func(t *testing.T) {
			curve, _, _, _, _, _, err := initCurve(name)
			if err != nil {
				t.Fatal(err)
			}
			order := scalarOrder(t, curve)
			size := (order.BitLen() + 7) / 8
			want := new(big.Int).Sub(order, big.NewInt(1)).FillBytes(make([]byte, size))
			// The first two draws must be rejected; the largest valid scalar
			// also proves that P-384/P-521 can use more than 256 bits.
			entropy := bytes.NewReader(bytes.Join([][]byte{
				make([]byte, size), order.FillBytes(make([]byte, size)), want,
			}, nil))
			got, err := randomSecret(curve, entropy)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, want) || entropy.Len() != 0 {
				t.Fatal("did not reject zero and the group order before accepting order - 1")
			}
		})
	}
}

func TestRandomSecretEntropyFailure(t *testing.T) {
	for _, name := range AvailableCurves() {
		t.Run(name, func(t *testing.T) {
			curve, _, _, _, _, _, err := initCurve(name)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := randomSecret(curve, bytes.NewReader(nil)); !errors.Is(err, io.EOF) {
				t.Fatalf("expected entropy failure, got %v", err)
			}
		})
	}
}

func TestEntropyFailureAbortsBothRoles(t *testing.T) {
	for _, name := range AvailableCurves() {
		for _, role := range []int{0, 1} {
			t.Run(name+string(rune('A'+role)), func(t *testing.T) {
				// Initialize a valid peer before replacing the entropy source.
				a, err := InitCurve([]byte("password"), 0, name)
				if err != nil {
					t.Fatal(err)
				}
				b, err := InitCurve([]byte("password"), 1, name)
				if err != nil {
					t.Fatal(err)
				}
				original := rand.Reader
				rand.Reader = bytes.NewReader(nil)
				t.Cleanup(func() { rand.Reader = original })
				if role == 0 {
					a, err = InitCurve([]byte("password"), 0, name)
				} else {
					err = b.Update(a.Bytes())
				}
				if !errors.Is(err, io.EOF) || a.HaveSessionKey() || b.HaveSessionKey() {
					t.Fatalf("entropy failure did not abort exchange: %v", err)
				}
			})
		}
	}
}

func TestBothRolesUseFullOrderSecrets(t *testing.T) {
	for _, tc := range []struct {
		name string
		size int
	}{{"p256", 32}, {"p384", 48}, {"p521", 66}, {"siec", 32}, {"ed25519", 32}} {
		t.Run(tc.name, func(t *testing.T) {
			for _, bound := range []bool{false, true} {
				init := func(role int) *Pake {
					t.Helper()
					var p *Pake
					var err error
					if bound {
						p, err = InitCurveWithIdentities([]byte("password"), role, tc.name, []byte("a"), []byte("b"))
					} else {
						p, err = InitCurve([]byte("password"), role, tc.name)
					}
					if err != nil {
						t.Fatal(err)
					}
					return p
				}
				a, b := init(0), init(1)
				if err := b.Update(a.Bytes()); err != nil {
					t.Fatal(err)
				}
				if err := a.Update(b.Bytes()); err != nil {
					t.Fatal(err)
				}
				for _, p := range []*Pake{a, b} {
					if len(p.Aα) != tc.size {
						t.Fatalf("role %d: got %d-byte secret, want %d", p.Role, len(p.Aα), tc.size)
					}
					if tc.name != "ed25519" {
						scalar := new(big.Int).SetBytes(p.Aα)
						if scalar.Sign() <= 0 || scalar.Cmp(scalarOrder(t, p.curve)) >= 0 {
							t.Fatal("secret scalar out of range")
						}
					}
				}
				if !bytes.Equal(a.K, b.K) {
					t.Fatal("session keys differ")
				}
			}
		})
	}
}
