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
	"crypto/ecdh"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"net"
	"time"
)

const (
	ikePayloadSA      = 33
	ikePayloadKE      = 34
	ikePayloadNonce   = 40
	ikePayloadNotify  = 41
	ikePayloadNone    = 0
	ikeExchangeSAInit = 34
	ikeFlagInitiator  = 0x08
	ikeFlagResponse   = 0x20
	ikeVersion2       = 0x20

	ikeNotifyNoProposalChosen      = 14
	ikeNotifyInvalidKEPayload      = 17
	ikeNotifyUsePPK                = 16435
	ikeNotifyPPKIdentity           = 16436
	ikeNotifyIntermediateSupported = 16438
	ikeTransformENCR               = 1
	ikeTransformPRF                = 2
	ikeTransformINTEG              = 3
	ikeTransformKE                 = 4
	ikeTransformADDKE1             = 6
	ikeTransformADDKE7             = 12
	ikeENCR_AES_CBC                = 12
	ikeENCR_AES_GCM_16             = 20
	ikePRF_HMAC_SHA2_256           = 5
	ikePRF_HMAC_SHA2_384           = 6
	ikePRF_HMAC_SHA2_512           = 7
	ikeINTEG_HMAC_SHA2_256_128     = 12
	ikeINTEG_NONE                  = 0
	ikeKE_MODP2048                 = 14
	ikeKE_ECP256                   = 19
	ikeKE_ECP384                   = 20
	ikeKE_CURVE25519               = 31
	ikeKE_MLKEM512                 = 35
	ikeKE_MLKEM768                 = 36
	ikeKE_MLKEM1024                = 37
	ikeAttrKeyLength               = 14
)

// ProbeIKEv2 sends a UDP IKE_SA_INIT and parses the responder's IKE_SA_INIT
// or NO_PROPOSAL_CHOSEN. The probe inventories DH groups, encryption, PRF,
// and RFC 9370 additional key-exchange transforms. It does not complete
// IKE_AUTH.
func ProbeIKEv2(ctx context.Context, endpoint string, timeout time.Duration) Asset {
	asset := Asset{Kind: "ikev2", Protocol: "ikev2", Location: unparsedEndpoint, Name: unparsedEndpoint}
	_, addr, err := splitHostPort(endpoint, "500")
	if err != nil {
		asset.Error = err.Error()
		return asset
	}
	asset.Location = addr
	asset.Name = endpointName(endpoint)
	ctx, cancel := withTimeout(ctx, timeout)
	defer cancel()

	groups := []uint16{ikeKE_ECP256, ikeKE_CURVE25519, ikeKE_MODP2048, ikeKE_ECP384}
	var last Asset
	for _, ke := range groups {
		got, retry, err := ikeProbeOnce(ctx, addr, timeout, ke, true)
		if err != nil {
			last = asset
			last.Error = err.Error()
			continue
		}
		if retry != 0 && retry != ke {
			got2, _, err2 := ikeProbeOnce(ctx, addr, timeout, retry, true)
			if err2 == nil {
				return got2
			}
		}
		if got.Error == "" || got.Properties["notify"] != "" {
			if got.Classification == ClassClassical || got.Properties["notify"] == "NO_PROPOSAL_CHOSEN" {
				classic, _, err3 := ikeProbeOnce(ctx, addr, timeout, ke, false)
				if err3 == nil && classic.Error == "" && classic.Classification != ClassUnknown {
					if classic.Classification == ClassHybrid {
						return classic
					}
					if got.Properties["notify"] == "NO_PROPOSAL_CHOSEN" {
						classic.Properties = prop(classic.Properties, "hybridProbe", "NO_PROPOSAL_CHOSEN")
						return classic
					}
				}
			}
			return got
		}
		last = got
	}
	if last.Error == "" && last.Kind == "" {
		asset.Error = "ikev2 probe failed"
		return asset
	}
	if last.Kind == "" {
		return asset
	}
	return last
}

func ikeProbeOnce(ctx context.Context, addr string, timeout time.Duration, keGroup uint16, withADDKE bool) (Asset, uint16, error) {
	asset := Asset{Kind: "ikev2", Protocol: "ikev2", Location: addr, Name: "ikev2 " + addr}
	req, spi, err := buildIKESAInit(keGroup, withADDKE)
	if err != nil {
		return asset, 0, err
	}
	_, port, _ := net.SplitHostPort(addr)
	wire := req
	if port == "4500" {
		wire = append([]byte{0, 0, 0, 0}, req...)
	}

	var d net.Dialer
	conn, err := d.DialContext(ctx, "udp", addr)
	if err != nil {
		return asset, 0, err
	}
	defer conn.Close()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	} else {
		_ = conn.SetDeadline(time.Now().Add(timeout))
	}
	if _, err := conn.Write(wire); err != nil {
		return asset, 0, err
	}
	buf := make([]byte, 65535)
	n, err := conn.Read(buf)
	if err != nil {
		return asset, 0, err
	}
	resp := buf[:n]
	if port == "4500" && len(resp) > 4 && resp[0] == 0 && resp[1] == 0 && resp[2] == 0 && resp[3] == 0 {
		resp = resp[4:]
	}
	parsed, retry, err := parseIKESAInit(resp, spi)
	if err != nil {
		return asset, 0, err
	}
	parsed.Location = addr
	parsed.Name = "ikev2 " + addr
	return parsed, retry, nil
}

type ikeTransform struct {
	typ    byte
	id     uint16
	keyLen uint16
}

func buildIKESAInit(keGroup uint16, withADDKE bool) ([]byte, [8]byte, error) {
	var spiI [8]byte
	if _, err := rand.Read(spiI[:]); err != nil {
		return nil, spiI, err
	}
	keData, err := ikePublicKey(keGroup)
	if err != nil {
		return nil, spiI, err
	}
	nonce := make([]byte, 32)
	if _, err := rand.Read(nonce); err != nil {
		return nil, spiI, err
	}

	transforms := []ikeTransform{
		{ikeTransformENCR, ikeENCR_AES_GCM_16, 16},
		{ikeTransformENCR, ikeENCR_AES_GCM_16, 32},
		{ikeTransformENCR, ikeENCR_AES_CBC, 32},
		{ikeTransformENCR, ikeENCR_AES_CBC, 16},
		{ikeTransformPRF, ikePRF_HMAC_SHA2_256, 0},
		{ikeTransformPRF, ikePRF_HMAC_SHA2_384, 0},
		{ikeTransformPRF, ikePRF_HMAC_SHA2_512, 0},
		{ikeTransformINTEG, ikeINTEG_HMAC_SHA2_256_128, 0},
		{ikeTransformINTEG, ikeINTEG_NONE, 0},
		{ikeTransformKE, keGroup, 0},
		{ikeTransformKE, ikeKE_ECP256, 0},
		{ikeTransformKE, ikeKE_CURVE25519, 0},
		{ikeTransformKE, ikeKE_MODP2048, 0},
		{ikeTransformKE, ikeKE_ECP384, 0},
	}
	if withADDKE {
		transforms = append(transforms,
			ikeTransform{ikeTransformADDKE1, ikeKE_MLKEM768, 0},
			ikeTransform{ikeTransformADDKE1, ikeKE_MLKEM1024, 0},
			ikeTransform{ikeTransformADDKE1, ikeKE_MLKEM512, 0},
		)
	}
	saBody := ikeEncodeSA(transforms)
	nextAfterSA := byte(ikePayloadKE)
	sa := ikeWrap(nextAfterSA, saBody)
	ke := ikeWrap(ikePayloadNonce, ikeKEBody(keGroup, keData))
	ni := ikeWrap(ikePayloadNotify, nonce)
	notify := ikeWrap(ikePayloadNone, ikeNotifyBody(ikeNotifyIntermediateSupported, nil))

	payloads := append(append(append(sa, ke...), ni...), notify...)
	hdr := make([]byte, 28)
	copy(hdr[0:8], spiI[:])
	hdr[16] = ikePayloadSA
	hdr[17] = ikeVersion2
	hdr[18] = ikeExchangeSAInit
	hdr[19] = ikeFlagInitiator
	binary.BigEndian.PutUint32(hdr[24:28], uint32(28+len(payloads)))
	return append(hdr, payloads...), spiI, nil
}

func ikeWrap(next byte, body []byte) []byte {
	out := make([]byte, 4+len(body))
	out[0] = next
	binary.BigEndian.PutUint16(out[2:4], uint16(4+len(body)))
	copy(out[4:], body)
	return out
}

func ikeEncodeSA(transforms []ikeTransform) []byte {
	var tbuf []byte
	for i, t := range transforms {
		tb := ikeEncodeTransform(t, i == len(transforms)-1)
		tbuf = append(tbuf, tb...)
	}
	prop := make([]byte, 8+len(tbuf))
	prop[0] = 0
	binary.BigEndian.PutUint16(prop[2:4], uint16(len(prop)))
	prop[4] = 1
	prop[5] = 1
	prop[6] = 0
	prop[7] = byte(len(transforms))
	copy(prop[8:], tbuf)
	return prop
}

func ikeEncodeTransform(t ikeTransform, last bool) []byte {
	attrLen := 0
	if t.keyLen > 0 {
		attrLen = 4
	}
	out := make([]byte, 8+attrLen)
	if last {
		out[0] = 0
	} else {
		out[0] = 3
	}
	binary.BigEndian.PutUint16(out[2:4], uint16(len(out)))
	out[4] = t.typ
	binary.BigEndian.PutUint16(out[6:8], t.id)
	if t.keyLen > 0 {
		binary.BigEndian.PutUint16(out[8:10], 0x8000|ikeAttrKeyLength)
		binary.BigEndian.PutUint16(out[10:12], t.keyLen*8)
	}
	return out
}

func ikeKEBody(group uint16, data []byte) []byte {
	out := make([]byte, 4+len(data))
	binary.BigEndian.PutUint16(out[0:2], group)
	copy(out[4:], data)
	return out
}

func ikeNotifyBody(msgType uint16, data []byte) []byte {
	out := make([]byte, 4+len(data))
	out[1] = 0
	binary.BigEndian.PutUint16(out[2:4], msgType)
	copy(out[4:], data)
	return out
}

func ikePublicKey(group uint16) ([]byte, error) {
	switch group {
	case ikeKE_ECP256:
		k, err := ecdh.P256().GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		raw := k.PublicKey().Bytes()
		if len(raw) != 65 || raw[0] != 4 {
			return nil, errors.New("ike p256 public key")
		}
		return raw[1:], nil
	case ikeKE_ECP384:
		k, err := ecdh.P384().GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		raw := k.PublicKey().Bytes()
		if len(raw) != 97 || raw[0] != 4 {
			return nil, errors.New("ike p384 public key")
		}
		return raw[1:], nil
	case ikeKE_CURVE25519:
		k, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		return k.PublicKey().Bytes(), nil
	case ikeKE_MODP2048:
		return ikeMODP2048Public()
	default:
		return nil, fmt.Errorf("unsupported ike ke group %d", group)
	}
}

func ikeMODP2048Public() ([]byte, error) {
	p, ok := new(big.Int).SetString(modp2048PrimeHex, 16)
	if !ok {
		return nil, errors.New("modp2048 prime")
	}
	privBytes := make([]byte, 32)
	if _, err := rand.Read(privBytes); err != nil {
		return nil, err
	}
	priv := new(big.Int).SetBytes(privBytes)
	pub := new(big.Int).Exp(big.NewInt(2), priv, p)
	out := make([]byte, 256)
	pub.FillBytes(out)
	return out, nil
}

// RFC 3526 2048-bit MODP prime.
const modp2048PrimeHex = "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3BE39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA051015728E5A8AACAA68FFFFFFFFFFFFFFFF"

type ikeParsed struct {
	encr   []string
	prf    []string
	integ  []string
	ke     []string
	addke  []string
	notify []string
	ppk    bool
	inter  bool
	retry  uint16
}

func parseIKESAInit(pkt []byte, spiI [8]byte) (Asset, uint16, error) {
	asset := Asset{Kind: "ikev2", Protocol: "ikev2"}
	if len(pkt) < 28 {
		return asset, 0, errors.New("ike packet too short")
	}
	if pkt[17]>>4 != 2 {
		return asset, 0, errors.New("not ikev2")
	}
	if pkt[18] != ikeExchangeSAInit {
		return asset, 0, fmt.Errorf("ike exchange %d", pkt[18])
	}
	if binary.BigEndian.Uint32(pkt[24:28]) != uint32(len(pkt)) {
		// Some stacks pad UDP. Accept a declared length that fits.
		decl := binary.BigEndian.Uint32(pkt[24:28])
		if decl < 28 || int(decl) > len(pkt) {
			return asset, 0, errors.New("ike length")
		}
		pkt = pkt[:decl]
	}
	if spiI != [8]byte{} && string(pkt[0:8]) != string(spiI[:]) {
		return asset, 0, errors.New("ike initiator spi mismatch")
	}
	parsed, err := parseIKEPayloads(pkt[16], pkt[28:])
	if err != nil {
		return asset, 0, err
	}
	asset.Properties = map[string]string{}
	if len(parsed.notify) > 0 {
		asset.Properties["notify"] = join(parsed.notify)
	}
	if parsed.ppk {
		asset.Properties["ppk"] = "USE_PPK"
	}
	if parsed.inter {
		asset.Properties["intermediate"] = "INTERMEDIATE_EXCHANGE_SUPPORTED"
	}
	asset.Properties["encryption"] = join(parsed.encr)
	asset.Properties["prf"] = join(parsed.prf)
	asset.Properties["integrity"] = join(parsed.integ)
	asset.Properties["ke"] = join(parsed.ke)
	asset.Properties["addke"] = join(parsed.addke)
	asset.Algorithms = append(asset.Algorithms, parsed.encr...)
	asset.Algorithms = append(asset.Algorithms, parsed.prf...)
	asset.Algorithms = append(asset.Algorithms, parsed.ke...)
	asset.Algorithms = append(asset.Algorithms, parsed.addke...)
	asset.Group = firstOrEmpty(parsed.ke)
	if len(parsed.addke) > 0 {
		asset.Group = parsed.addke[0]
	}
	asset.Cipher = firstOrEmpty(parsed.encr)
	asset.Classification = classifyIKE(parsed.ke, parsed.addke, parsed.ppk, parsed.inter)
	if len(parsed.ke) == 0 && len(parsed.addke) == 0 && containsNotify(parsed.notify, "NO_PROPOSAL_CHOSEN") {
		asset.Classification = ClassUnknown
		asset.Properties["note"] = "responder returned NO_PROPOSAL_CHOSEN for the offered transforms"
	}
	asset.Version = "IKEv2"
	return asset, parsed.retry, nil
}

func containsNotify(list []string, want string) bool {
	for _, n := range list {
		if n == want {
			return true
		}
	}
	return false
}

func parseIKEPayloads(next byte, body []byte) (ikeParsed, error) {
	var out ikeParsed
	for next != ikePayloadNone {
		if len(body) < 4 {
			return out, errors.New("ike payload truncated")
		}
		this := next
		next = body[0]
		plen := int(binary.BigEndian.Uint16(body[2:4]))
		if plen < 4 || plen > len(body) {
			return out, errors.New("ike payload length")
		}
		payload := body[4:plen]
		body = body[plen:]
		switch this {
		case ikePayloadSA:
			encr, prf, integ, ke, addke, err := parseIKESA(payload)
			if err != nil {
				return out, err
			}
			out.encr, out.prf, out.integ, out.ke, out.addke = encr, prf, integ, ke, addke
		case ikePayloadNotify:
			name, group, ppk, inter, err := parseIKENotify(payload)
			if err != nil {
				return out, err
			}
			if name != "" {
				out.notify = append(out.notify, name)
			}
			if group != 0 {
				out.retry = group
			}
			out.ppk = out.ppk || ppk
			out.inter = out.inter || inter
		case ikePayloadKE, ikePayloadNonce:
			// Recorded indirectly through the SA selection.
		default:
			// CERTREQ, vendor id, and other payloads are ignored.
		}
	}
	return out, nil
}

func parseIKESA(payload []byte) (encr, prf, integ, ke, addke []string, err error) {
	rest := payload
	for len(rest) >= 8 {
		plen := int(binary.BigEndian.Uint16(rest[2:4]))
		if plen < 8 || plen > len(rest) {
			return nil, nil, nil, nil, nil, errors.New("ike proposal length")
		}
		prop := rest[:plen]
		rest = rest[plen:]
		spiSize := int(prop[6])
		num := int(prop[7])
		off := 8 + spiSize
		for i := 0; i < num && off+8 <= len(prop); i++ {
			tlen := int(binary.BigEndian.Uint16(prop[off+2 : off+4]))
			if tlen < 8 || off+tlen > len(prop) {
				break
			}
			typ := prop[off+4]
			id := binary.BigEndian.Uint16(prop[off+6 : off+8])
			name := ikeTransformName(typ, id)
			switch typ {
			case ikeTransformENCR:
				encr = append(encr, name)
			case ikeTransformPRF:
				prf = append(prf, name)
			case ikeTransformINTEG:
				integ = append(integ, name)
			case ikeTransformKE:
				ke = append(ke, name)
			default:
				if typ >= ikeTransformADDKE1 && typ <= ikeTransformADDKE7 {
					addke = append(addke, fmt.Sprintf("ADDKE%d:%s", typ-5, name))
				}
			}
			off += tlen
		}
		if prop[0] == 0 {
			break
		}
	}
	return encr, prf, integ, ke, addke, nil
}

func parseIKENotify(payload []byte) (name string, group uint16, ppk, intermediate bool, err error) {
	if len(payload) < 4 {
		return "", 0, false, false, errors.New("ike notify truncated")
	}
	spiSize := int(payload[1])
	msg := binary.BigEndian.Uint16(payload[2:4])
	data := payload[4:]
	if spiSize > 0 && len(data) >= spiSize {
		data = data[spiSize:]
	}
	switch msg {
	case ikeNotifyNoProposalChosen:
		return "NO_PROPOSAL_CHOSEN", 0, false, false, nil
	case ikeNotifyInvalidKEPayload:
		if len(data) >= 2 {
			group = binary.BigEndian.Uint16(data[:2])
		}
		return "INVALID_KE_PAYLOAD", group, false, false, nil
	case ikeNotifyUsePPK, ikeNotifyPPKIdentity:
		return "USE_PPK", 0, true, false, nil
	case ikeNotifyIntermediateSupported:
		return "INTERMEDIATE_EXCHANGE_SUPPORTED", 0, false, true, nil
	default:
		return fmt.Sprintf("NOTIFY_%d", msg), 0, false, false, nil
	}
}

func ikeTransformName(typ byte, id uint16) string {
	switch typ {
	case ikeTransformENCR:
		switch id {
		case 12:
			return "ENCR_AES_CBC"
		case 13:
			return "ENCR_AES_CTR"
		case 20:
			return "ENCR_AES_GCM_16"
		case 28:
			return "ENCR_CHACHA20_POLY1305"
		default:
			return fmt.Sprintf("ENCR_%d", id)
		}
	case ikeTransformPRF:
		switch id {
		case 2:
			return "PRF_HMAC_SHA1"
		case 5:
			return "PRF_HMAC_SHA2_256"
		case 6:
			return "PRF_HMAC_SHA2_384"
		case 7:
			return "PRF_HMAC_SHA2_512"
		default:
			return fmt.Sprintf("PRF_%d", id)
		}
	case ikeTransformINTEG:
		switch id {
		case 0:
			return "NONE"
		case 12:
			return "AUTH_HMAC_SHA2_256_128"
		case 13:
			return "AUTH_HMAC_SHA2_384_192"
		case 14:
			return "AUTH_HMAC_SHA2_512_256"
		default:
			return fmt.Sprintf("INTEG_%d", id)
		}
	default:
		return ikeKEName(id)
	}
}

func ikeKEName(id uint16) string {
	switch id {
	case 1:
		return "modp768"
	case 2:
		return "modp1024"
	case 5:
		return "modp1536"
	case 14:
		return "modp2048"
	case 15:
		return "modp3072"
	case 16:
		return "modp4096"
	case 19:
		return "ecp256"
	case 20:
		return "ecp384"
	case 21:
		return "ecp521"
	case 31:
		return "curve25519"
	case 32:
		return "curve448"
	case 35:
		return "ml-kem-512"
	case 36:
		return "ml-kem-768"
	case 37:
		return "ml-kem-1024"
	default:
		return fmt.Sprintf("ke-%d", id)
	}
}

// BuildIKESAInitResponse is used by tests to emit a responder IKE_SA_INIT.
func BuildIKESAInitResponse(spiI [8]byte, keGroup uint16, addke uint16, noProposal bool) ([]byte, error) {
	var spiR [8]byte
	if _, err := rand.Read(spiR[:]); err != nil {
		return nil, err
	}
	hdr := make([]byte, 28)
	copy(hdr[0:8], spiI[:])
	copy(hdr[8:16], spiR[:])
	hdr[17] = ikeVersion2
	hdr[18] = ikeExchangeSAInit
	hdr[19] = ikeFlagResponse
	var payloads []byte
	if noProposal {
		hdr[16] = ikePayloadNotify
		payloads = ikeWrap(ikePayloadNone, ikeNotifyBody(ikeNotifyNoProposalChosen, nil))
	} else {
		transforms := []ikeTransform{
			{ikeTransformENCR, ikeENCR_AES_GCM_16, 16},
			{ikeTransformPRF, ikePRF_HMAC_SHA2_256, 0},
			{ikeTransformINTEG, ikeINTEG_NONE, 0},
			{ikeTransformKE, keGroup, 0},
		}
		if addke != 0 {
			transforms = append(transforms, ikeTransform{ikeTransformADDKE1, addke, 0})
		}
		keData, err := ikePublicKey(keGroup)
		if err != nil {
			keData = make([]byte, 64)
		}
		nonce := make([]byte, 32)
		_, _ = rand.Read(nonce)
		hdr[16] = ikePayloadSA
		sa := ikeWrap(ikePayloadKE, ikeEncodeSA(transforms))
		ke := ikeWrap(ikePayloadNonce, ikeKEBody(keGroup, keData))
		nr := ikeWrap(ikePayloadNotify, nonce)
		noteType := uint16(ikeNotifyIntermediateSupported)
		if addke == 0 {
			noteType = 16388 // NAT_DETECTION_SOURCE_IP, ignored by the parser
		}
		note := ikeWrap(ikePayloadNone, ikeNotifyBody(noteType, make([]byte, 20)))
		payloads = append(append(append(sa, ke...), nr...), note...)
	}
	binary.BigEndian.PutUint32(hdr[24:28], uint32(28+len(payloads)))
	return append(hdr, payloads...), nil
}

func ParseInitiatorSPI(pkt []byte) ([8]byte, error) {
	var spi [8]byte
	if len(pkt) < 28 {
		return spi, errors.New("short ike packet")
	}
	copy(spi[:], pkt[0:8])
	return spi, nil
}
