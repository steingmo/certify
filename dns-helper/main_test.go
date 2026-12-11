package main

import (
	"bytes"
	"encoding/json"
	"net"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestAuthenticatedUpdate(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	const key = "dGVzdC1rZXk="
	changes := make(chan dns.RR, 2)
	server := &dns.Server{Listener: listener, MsgAcceptFunc: func(dns.Header) dns.MsgAcceptAction { return dns.MsgAccept }, TsigSecret: map[string]string{"certify.": key}, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
		response := new(dns.Msg).SetReply(req)
		if w.TsigStatus() != nil || req.IsTsig() == nil || req.Opcode != dns.OpcodeUpdate || len(req.Ns) != 1 {
			response.Rcode = dns.RcodeRefused
		} else {
			changes <- req.Ns[0]
			response.SetTsig("certify.", dns.HmacSHA256, 300, time.Now().Unix())
		}
		w.WriteMsg(response)
	})}
	go server.ActivateAndServe()
	defer server.Shutdown()
	for action, class := range map[string]uint16{"add": dns.ClassINET, "remove": dns.ClassNONE} {
		input, _ := json.Marshal(map[string]any{"type": "rfc2136", "action": action, "zone": "example.org", "name": "_acme-challenge", "value": "token", "config": map[string]string{"key": key, "key_name": "certify", "key_alg": "hmac-sha256", "server": listener.Addr().String()}})
		if err := change(bytes.NewReader(input)); err != nil {
			t.Fatal(err)
		}
		rec := (<-changes).(*dns.TXT)
		if rec.Hdr.Class != class || rec.Hdr.Name != "_acme-challenge.example.org." || len(rec.Txt) != 1 || rec.Txt[0] != "token" {
			t.Fatal(rec)
		}
	}
}
