package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"text/tabwriter"
	"time"
)

const cliUsage = `usage (needs GATE_URL, e.g. http://127.0.0.1:9180, and GATE_TOKEN):
  access-gate allow <ip|cidr> --site NAME [--ttl 2h] [--path /admin] [--label TEXT]
  access-gate revoke <entry-id> --site NAME
  access-gate list --site NAME`

// runCLI handles the API client subcommands; ok=false means args are not a CLI command.
func runCLI(args []string, stdout io.Writer, getenv func(string) string, client *http.Client) (bool, error) {
	if len(args) == 0 || (args[0] != "allow" && args[0] != "revoke" && args[0] != "list") {
		return false, nil
	}
	cmd := args[0]
	fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	site := fs.String("site", "", "")
	ttl := fs.String("ttl", "", "")
	path := fs.String("path", "", "")
	label := fs.String("label", "", "")
	// accept the positional argument before or after the flags
	var pos []string
	rest := args[1:]
	for len(rest) > 0 {
		if err := fs.Parse(rest); err != nil {
			return true, fmt.Errorf("%v\n%s", err, cliUsage)
		}
		if rest = fs.Args(); len(rest) > 0 {
			pos, rest = append(pos, rest[0]), rest[1:]
		}
	}
	base, token := strings.TrimRight(getenv("GATE_URL"), "/"), getenv("GATE_TOKEN")
	if base == "" || token == "" || *site == "" || (cmd != "list" && len(pos) != 1) || (cmd == "list" && len(pos) != 0) {
		return true, errors.New(cliUsage)
	}
	endpoint := base + "/api/v1/sites/" + url.PathEscape(*site) + "/entries"

	var req *http.Request
	var err error
	switch cmd {
	case "allow":
		body, _ := json.Marshal(apiEntryIn{CIDR: pos[0], Path: *path, Label: *label, TTL: *ttl})
		req, err = http.NewRequest("POST", endpoint, bytes.NewReader(body))
		if req != nil {
			req.Header.Set("Content-Type", "application/json")
		}
	case "revoke":
		req, err = http.NewRequest("DELETE", endpoint+"/"+url.PathEscape(pos[0]), nil)
	case "list":
		req, err = http.NewRequest("GET", endpoint, nil)
	}
	if err != nil {
		return true, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := client.Do(req)
	if err != nil {
		return true, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return true, err
	}
	if resp.StatusCode >= 300 {
		var e struct{ Error string }
		if json.Unmarshal(raw, &e) == nil && e.Error != "" {
			return true, fmt.Errorf("%s: %s", resp.Status, e.Error)
		}
		return true, errors.New(resp.Status)
	}

	switch cmd {
	case "allow":
		var e apiEntry
		if err := json.Unmarshal(raw, &e); err != nil {
			return true, err
		}
		fmt.Fprintf(stdout, "allowed %s on %s%s (%s)\n", e.CIDR, *site, e.Path, expiryText(e.ExpiresAt))
	case "revoke":
		fmt.Fprintf(stdout, "revoked entry %s on %s\n", pos[0], *site)
	case "list":
		var es []apiEntry
		if err := json.Unmarshal(raw, &es); err != nil {
			return true, err
		}
		tw := tabwriter.NewWriter(stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(tw, "ID\tCIDR\tPATH\tLABEL\tEXPIRES")
		for _, e := range es {
			exp := "-"
			if e.ExpiresAt != nil {
				exp = e.ExpiresAt.Local().Format(time.DateTime)
			}
			fmt.Fprintf(tw, "%d\t%s\t%s\t%s\t%s\n", e.ID, e.CIDR, e.Path, e.Label, exp)
		}
		tw.Flush()
	}
	return true, nil
}

func cliMain() bool {
	ok, err := runCLI(os.Args[1:], os.Stdout, os.Getenv, &http.Client{Timeout: 15 * time.Second})
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	return ok
}
