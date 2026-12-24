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
	"net"
	"strings"
	"testing"
	"time"
)

func TestProbeIKEv2HybridADDKE(t *testing.T) {
	pc := listenUDP(t)
	go serveIKE(t, pc, ikeKE_ECP256, ikeKE_MLKEM768, false)
	asset := ProbeIKEv2(context.Background(), pc.LocalAddr().String(), 3*time.Second)
	if asset.Error != "" {
		t.Fatalf("ike probe: %s", asset.Error)
	}
	if asset.Classification != ClassHybrid {
		t.Fatalf("classification = %s props=%v", asset.Classification, asset.Properties)
	}
	if !strings.Contains(asset.Properties["addke"], "ml-kem-768") {
		t.Fatalf("addke = %s", asset.Properties["addke"])
	}
	if asset.Properties["encryption"] == "" || asset.Properties["prf"] == "" {
		t.Fatalf("missing transforms: %+v", asset.Properties)
	}
}

func TestProbeIKEv2Classical(t *testing.T) {
	pc := listenUDP(t)
	go serveIKE(t, pc, ikeKE_ECP256, 0, false)
	asset := ProbeIKEv2(context.Background(), pc.LocalAddr().String(), 3*time.Second)
	if asset.Error != "" {
		t.Fatalf("ike probe: %s props=%v", asset.Error, asset.Properties)
	}
	if asset.Classification != ClassClassical {
		t.Fatalf("classification = %s props=%v", asset.Classification, asset.Properties)
	}
	if !strings.Contains(asset.Properties["ke"], "ecp256") {
		t.Fatalf("ke = %s", asset.Properties["ke"])
	}
}

func TestProbeIKEv2NoProposalChosen(t *testing.T) {
	pc := listenUDP(t)
	go serveIKE(t, pc, 0, 0, true)
	asset := ProbeIKEv2(context.Background(), pc.LocalAddr().String(), 3*time.Second)
	if asset.Error != "" {
		t.Fatalf("ike probe: %s", asset.Error)
	}
	if asset.Properties["notify"] != "NO_PROPOSAL_CHOSEN" && asset.Properties["hybridProbe"] != "NO_PROPOSAL_CHOSEN" {
		t.Fatalf("notify = %+v", asset.Properties)
	}
}

func listenUDP(t *testing.T) net.PacketConn {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	return pc
}

func serveIKE(t *testing.T, pc net.PacketConn, ke, addke uint16, noProposal bool) {
	t.Helper()
	buf := make([]byte, 65535)
	_ = pc.SetReadDeadline(time.Now().Add(5 * time.Second))
	for i := 0; i < 4; i++ {
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		spi, err := ParseInitiatorSPI(buf[:n])
		if err != nil {
			continue
		}
		resp, err := BuildIKESAInitResponse(spi, ke, addke, noProposal)
		if err != nil {
			return
		}
		_, _ = pc.WriteTo(resp, addr)
		if !noProposal {
			return
		}
	}
}
