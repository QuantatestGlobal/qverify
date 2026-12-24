// Copyright (c) 2026 Quantatest Global Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Package pqc selects a signature algorithm and calls the Go standard library.
//
// ML-DSA-65 and ML-DSA-87 are FIPS 204 parameter sets from crypto/mldsa.
// The default is ML-DSA-87 (NIST security category 5). SLH-DSA is a
// recognized FIPS 205 algorithm id so a policy can name it. This build's
// Go standard library does not implement SLH-DSA, and this package refuses
// to sign or verify that id rather than substituting ML-DSA.
//
// Every signature requires a non-empty domain-separation context. For ML-DSA
// that string is the FIPS 204 context passed into crypto/mldsa.
package pqc

import (
	"crypto/mldsa"
	"errors"
	"fmt"
	"strings"
)

// Recognized algorithm ids. The stored form is the canonical string.
const (
	MLDSA65 = "ML-DSA-65"
	MLDSA87 = "ML-DSA-87"
	SLHDSA  = "SLH-DSA"

	// DefaultAlgorithm is the parameter set qsign and qaudit use when a
	// caller does not name one.
	DefaultAlgorithm = MLDSA87
)

// Domain-separation contexts. They are application strings, at most 255
// bytes. For ML-DSA they are the FIPS 204 context.
const (
	ContextWithdrawal = "QuantatestGlobal/qsign/withdrawal-approval/v1"
	ContextAudit      = "QuantatestGlobal/qaudit/report/v1"
)

// ErrContext is returned when a caller omits the domain-separation context
// or supplies one longer than 255 bytes.
var ErrContext = errors.New("pqc: domain-separation context must be 1 to 255 bytes")

// ErrAlgorithm is returned for an id this package does not recognize.
var ErrAlgorithm = errors.New("pqc: unrecognized algorithm")

// ErrUnavailable is returned when the id is recognized but this build cannot
// perform the operation. Callers must not retry with a different algorithm.
var ErrUnavailable = errors.New("pqc: algorithm is not available in this build")

// Normalize returns the canonical algorithm id. An empty string selects
// DefaultAlgorithm.
func Normalize(id string) (string, error) {
	switch strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(id), "_", "-")) {
	case "", "DEFAULT":
		return DefaultAlgorithm, nil
	case "ML-DSA-65", "MLDSA65", "MLDSA-65":
		return MLDSA65, nil
	case "ML-DSA-87", "MLDSA87", "MLDSA-87":
		return MLDSA87, nil
	case "SLH-DSA", "SLHDSA", "SLHDSA-SHAKE-256F":
		return SLHDSA, nil
	default:
		return "", fmt.Errorf("%w: %q", ErrAlgorithm, id)
	}
}

// Available reports whether this build can sign and verify id.
func Available(id string) bool {
	canon, err := Normalize(id)
	if err != nil {
		return false
	}
	switch canon {
	case MLDSA65, MLDSA87:
		return true
	default:
		return false
	}
}

// UnavailableError explains a recognized algorithm this build will not perform.
func UnavailableError(id string) error {
	canon, err := Normalize(id)
	if err != nil {
		return err
	}
	if Available(canon) {
		return nil
	}
	return fmt.Errorf("%w: %s is a FIPS 205 algorithm id, and crypto/mldsa in this Go toolchain does not implement it; refusing to substitute another algorithm", ErrUnavailable, canon)
}

// Generate returns a fresh seed and public key for algorithm.
func Generate(algorithm string) (seed, public []byte, err error) {
	params, err := mldsaParams(algorithm)
	if err != nil {
		return nil, nil, err
	}
	sk, err := mldsa.GenerateKey(params)
	if err != nil {
		return nil, nil, err
	}
	return append([]byte(nil), sk.Bytes()...), append([]byte(nil), sk.PublicKey().Bytes()...), nil
}

// PublicFromSeed derives the public key for a seed.
func PublicFromSeed(algorithm string, seed []byte) ([]byte, error) {
	sk, err := privateKey(algorithm, seed)
	if err != nil {
		return nil, err
	}
	return append([]byte(nil), sk.PublicKey().Bytes()...), nil
}

// Sign signs message with seed under context. context is the FIPS 204 context
// for ML-DSA and must be non-empty.
func Sign(algorithm string, seed, message []byte, context string) ([]byte, error) {
	if err := checkContext(context); err != nil {
		return nil, err
	}
	sk, err := privateKey(algorithm, seed)
	if err != nil {
		return nil, err
	}
	sig, err := sk.Sign(nil, message, &mldsa.Options{Context: context})
	if err != nil {
		return nil, fmt.Errorf("pqc: sign: %w", err)
	}
	return sig, nil
}

// Verify checks a signature. algorithm is the id recorded in the payload.
// The context must be the same string that was used to sign.
func Verify(algorithm string, public, message, signature []byte, context string) error {
	if err := checkContext(context); err != nil {
		return err
	}
	params, err := mldsaParams(algorithm)
	if err != nil {
		return err
	}
	pk, err := mldsa.NewPublicKey(params, public)
	if err != nil {
		return fmt.Errorf("pqc: public key: %w", err)
	}
	if err := mldsa.Verify(pk, message, signature, &mldsa.Options{Context: context}); err != nil {
		return fmt.Errorf("pqc: verify: %w", err)
	}
	return nil
}

func mldsaParams(algorithm string) (mldsa.Parameters, error) {
	canon, err := Normalize(algorithm)
	if err != nil {
		return mldsa.Parameters{}, err
	}
	switch canon {
	case MLDSA65:
		return mldsa.MLDSA65(), nil
	case MLDSA87:
		return mldsa.MLDSA87(), nil
	default:
		if err := UnavailableError(canon); err != nil {
			return mldsa.Parameters{}, err
		}
		return mldsa.Parameters{}, fmt.Errorf("%w: %s", ErrAlgorithm, canon)
	}
}

func privateKey(algorithm string, seed []byte) (*mldsa.PrivateKey, error) {
	params, err := mldsaParams(algorithm)
	if err != nil {
		return nil, err
	}
	sk, err := mldsa.NewPrivateKey(params, seed)
	if err != nil {
		return nil, fmt.Errorf("pqc: private key: %w", err)
	}
	return sk, nil
}

func checkContext(context string) error {
	if len(context) == 0 || len(context) > 255 {
		return ErrContext
	}
	return nil
}
