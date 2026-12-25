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

package scanner

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

var endpointProbes = map[string]func(context.Context, string, time.Duration) Asset{
	"tls":   ProbeTLS,
	"ssh":   ProbeSSH,
	"ikev2": ProbeIKEv2,
}

func assertNoSecret(t *testing.T, asset Asset) {
	t.Helper()
	out, err := json.Marshal(asset)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"S3cret", "4321"} {
		if strings.Contains(string(out), secret) {
			t.Fatalf("asset contains part of the secret: %s", out)
		}
	}
}

func TestProbesKeepPasswordOutOfAsset(t *testing.T) {
	cases := map[string]string{
		"user and password":    "app:S3cretPw@host.invalid",
		"with port":            "app:S3cretPw@host.invalid:22",
		"ssh scheme":           "ssh://git:S3cretPw@host.invalid",
		"tls scheme":           "tls://app:S3cretPw@host.invalid:443/path",
		"other scheme":         "https://app:S3cretPw@host.invalid",
		"slash in password":    "ssh://git:4321/S3cretPw@host.invalid",
		"space in password":    "git:S3cret Pw@host.invalid",
		"at sign in password":  "git:S3cret@Pw@host.invalid",
		"query without a path": "host.invalid:443?token=S3cretPw",
		"fragment":             "host.invalid#S3cretPw",
	}
	for kind, probe := range endpointProbes {
		for name, raw := range cases {
			t.Run(kind+"/"+name, func(t *testing.T) {
				asset := probe(context.Background(), raw, time.Second)
				if asset.Error == "" {
					t.Fatal("expected an error")
				}
				if asset.Name != unparsedEndpoint || asset.Location != unparsedEndpoint {
					t.Errorf("name %q, location %q", asset.Name, asset.Location)
				}
				assertNoSecret(t, asset)
			})
		}
	}
}

func TestProbesKeepPathAndQueryOutOfAsset(t *testing.T) {
	// The canceled context stops each probe before it uses the network.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for kind, probe := range endpointProbes {
		t.Run(kind, func(t *testing.T) {
			asset := probe(ctx, "tls://host.invalid:443/login?token=S3cretPw", time.Second)
			if asset.Location != "host.invalid:443" {
				t.Errorf("location %q", asset.Location)
			}
			assertNoSecret(t, asset)
		})
	}
}

func TestEndpointNameKeepsPlainEndpoints(t *testing.T) {
	for in, want := range map[string]string{
		"db.example":               "db.example",
		"db.example:8443":          "db.example:8443",
		"[::1]:22":                 "[::1]:22",
		"tls://db.example":         "tls://db.example",
		"ssh://db.example:22/repo": "ssh://db.example:22",
		"db.example/login?a=b":     "db.example",
	} {
		if got := endpointName(in); got != want {
			t.Errorf("endpointName(%q) = %q, want %q", in, got, want)
		}
		if _, _, err := splitHostPort(in, "443"); err != nil {
			t.Errorf("splitHostPort(%q): %v", in, err)
		}
	}
}
