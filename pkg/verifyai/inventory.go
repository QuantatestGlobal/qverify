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

package verifyai

import (
	"encoding/json"
	"strings"
)

func collectInventory(raw []byte, snap *Snapshot) {
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		return
	}
	walkInventory(v, snap, "")
	hosts := map[string]bool{}
	var groups []string
	for _, ep := range snap.Endpoints {
		key := ep.ID
		if key == "" {
			key = ep.Location
		}
		if key != "" {
			hosts[key] = true
		}
		if hybridGroup(ep.Group) {
			groups = append(groups, ep.Group)
		}
	}
	if snap.HostCount == 0 {
		snap.HostCount = len(hosts)
	}
	snap.HybridGroups = uniqueSorted(append(snap.HybridGroups, groups...))
	if snap.Endpoints == nil {
		snap.Endpoints = []Endpoint{}
	}
	if snap.Certs == nil {
		snap.Certs = []Cert{}
	}
	if snap.HybridGroups == nil {
		snap.HybridGroups = []string{}
	}
}

func walkInventory(v any, snap *Snapshot, hint string) {
	switch node := v.(type) {
	case map[string]any:
		ingestObject(node, snap, hint)
		for k, child := range node {
			walkInventory(child, snap, k)
		}
	case []any:
		for _, child := range node {
			walkInventory(child, snap, hint)
		}
	}
}

func ingestObject(obj map[string]any, snap *Snapshot, hint string) {
	group := firstString(obj, "negotiated_group", "verified_group", "hybrid_group", "group", "Group")
	cipher := firstString(obj, "cipher_suite", "cipher", "CipherSuite")
	version := firstString(obj, "tls_version", "version", "TLSVersion")
	location := firstString(obj, "endpoint", "host", "listen_tls", "location", "address", "name", "id")
	if group == "" {
		group = propertyValue(obj, "quantatest:group", "qscan:group", "negotiated_group")
	}
	if cipher == "" {
		cipher = propertyValue(obj, "quantatest:cipher", "cipher")
	}
	if location == "" {
		location = propertyValue(obj, "quantatest:location", "qscan:path")
	}
	if t, ok := scanTarget(obj, location, hint); ok {
		snap.targets = append(snap.targets, t)
	}
	if group != "" || cipher != "" || looksLikeEndpoint(obj, hint) {
		id := location
		if id == "" {
			id = firstString(obj, "bom-ref", "id")
		}
		if id != "" || group != "" {
			class := "unknown"
			switch {
			case hybridGroup(group):
				class = "hybrid"
			case classicalGroup(group) || group != "":
				class = "classical"
			}
			snap.Endpoints = appendEndpoint(snap.Endpoints, Endpoint{
				ID: id, Location: location, Group: group, Cipher: cipher,
				TLSVersion: version, Classification: class,
			})
		}
	}

	notAfter := firstString(obj, "not_after", "notAfter", "NotAfter", "notValidAfter")
	if notAfter == "" {
		notAfter = propertyValue(obj, "quantatest:notAfter", "not_after")
	}
	if certProps, ok := obj["certificateProperties"].(map[string]any); ok {
		if notAfter == "" {
			notAfter = firstString(certProps, "notValidAfter", "notAfter")
		}
		name := firstString(certProps, "subjectName")
		if name == "" {
			name = firstString(obj, "name")
		}
		if notAfter != "" {
			snap.Certs = appendCert(snap.Certs, Cert{Name: name, Location: location, NotAfter: notAfter})
		}
	} else if notAfter != "" && (firstString(obj, "subject", "subjectName") != "" || strings.Contains(strings.ToLower(hint), "cert")) {
		snap.Certs = appendCert(snap.Certs, Cert{
			Name: firstString(obj, "subject", "subjectName", "name"), Location: location, NotAfter: notAfter,
		})
	}

	if suites, ok := obj["cipherSuites"].([]any); ok {
		for _, item := range suites {
			m, _ := item.(map[string]any)
			if m == nil {
				continue
			}
			name := firstString(m, "name")
			if name != "" && cipher == "" {
				cipher = name
			}
		}
	}
}

func looksLikeEndpoint(obj map[string]any, hint string) bool {
	if firstString(obj, "endpoint", "listen_tls", "negotiated_group", "verified_group") != "" {
		return true
	}
	h := strings.ToLower(hint)
	return h == "tls_probes" || h == "nodes" || h == "hosts"
}

func firstString(obj map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := obj[k]; ok {
			if s, ok := v.(string); ok && strings.TrimSpace(s) != "" {
				return strings.TrimSpace(s)
			}
		}
	}
	return ""
}

func propertyValue(obj map[string]any, names ...string) string {
	props, _ := obj["properties"].([]any)
	want := map[string]bool{}
	for _, n := range names {
		want[n] = true
	}
	for _, p := range props {
		m, _ := p.(map[string]any)
		if m == nil {
			continue
		}
		name, _ := m["name"].(string)
		if want[name] {
			if v, ok := m["value"].(string); ok {
				return v
			}
		}
	}
	return ""
}

func appendEndpoint(list []Endpoint, ep Endpoint) []Endpoint {
	key := ep.ID + "|" + ep.Location + "|" + ep.Group + "|" + ep.Cipher
	for _, have := range list {
		if have.ID+"|"+have.Location+"|"+have.Group+"|"+have.Cipher == key {
			return list
		}
	}
	return append(list, ep)
}

func appendCert(list []Cert, cert Cert) []Cert {
	key := cert.Name + "|" + cert.Location + "|" + cert.NotAfter
	for _, have := range list {
		if have.Name+"|"+have.Location+"|"+have.NotAfter == key {
			return list
		}
	}
	return append(list, cert)
}
