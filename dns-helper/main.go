// A single DNS change per invocation. Credentials arrive on stdin only.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/libdns/googleclouddns"
	"github.com/libdns/libdns"
	"github.com/libdns/namecheap"
	"github.com/libdns/ovh"
	"github.com/libdns/rfc2136"
	"github.com/libdns/route53"
)

type provider interface {
	libdns.RecordAppender
	libdns.RecordDeleter
}

func change(reader io.Reader) error {
	var input struct {
		Type, Action, Zone, Name, Value string
		Config                          json.RawMessage
	}
	if err := json.NewDecoder(reader).Decode(&input); err != nil {
		return err
	}
	var p provider
	switch input.Type {
	case "route53":
		p = &route53.Provider{Region: "us-east-1"}
	case "google":
		p = &googleclouddns.Provider{}
	case "ovh":
		p = &ovh.Provider{}
	case "namecheap":
		p = &namecheap.Provider{}
	case "rfc2136":
		p = &rfc2136.Provider{}
	default:
		return fmt.Errorf("unknown provider")
	}
	if err := json.Unmarshal(input.Config, p); err != nil {
		return err
	}
	if input.Name == "" || input.Value == "" || input.Zone == "" {
		return fmt.Errorf("incomplete TXT record")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	records := []libdns.Record{libdns.TXT{Name: input.Name, Text: input.Value, TTL: 120 * time.Second}}
	switch input.Action {
	case "add":
		_, err := p.AppendRecords(ctx, input.Zone+".", records)
		return err
	case "remove":
		_, err := p.DeleteRecords(ctx, input.Zone+".", records)
		return err
	default:
		return fmt.Errorf("invalid action")
	}
}

func main() {
	if change(os.Stdin) != nil {
		// Provider errors can contain credentials or signed URLs.
		fmt.Fprintln(os.Stderr, "DNS update failed")
		os.Exit(1)
	}
}
