package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/omerdikyol/carom/internal/pool"
)

// top shows the admin API's pools in the terminal and refreshes them. It is the
// read-only counterpart of /pools; there is deliberately no web console.
func top(args []string, w io.Writer) int {
	fs := flag.NewFlagSet("top", flag.ContinueOnError)
	fs.SetOutput(w)
	admin := fs.String("admin", "http://127.0.0.1:9090", "admin base URL (the -admin address of a running carom)")
	token := fs.String("token", "", "bearer token if the admin API needs one (default: env CAROM_ADMIN_TOKEN)")
	interval := fs.Duration("interval", time.Second, "refresh interval")
	once := fs.Bool("once", false, "print one snapshot and exit")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	tok := cmpOr(*token, os.Getenv("CAROM_ADMIN_TOKEN"))
	base := strings.TrimRight(*admin, "/")
	tty := false
	if f, ok := w.(*os.File); ok {
		if st, err := f.Stat(); err == nil {
			tty = st.Mode()&os.ModeCharDevice != 0
		}
	}
	for {
		pools, err := fetchPools(base, tok)
		if err != nil {
			fmt.Fprintln(w, "carom top:", err)
			return 1
		}
		active, _ := fetchActive(base, tok)
		if tty && !*once {
			fmt.Fprint(w, "\x1b[H\x1b[2J")
		}
		renderPools(w, pools, active, time.Now())
		if *once {
			return 0
		}
		time.Sleep(*interval)
	}
}

func get(url, token string) (*http.Response, error) {
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return nil, err
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != 200 {
		resp.Body.Close()
		return nil, fmt.Errorf("%s: %s", url, resp.Status)
	}
	return resp, nil
}

func fetchPools(base, token string) (map[string][]pool.Snapshot, error) {
	resp, err := get(base+"/pools", token)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var out map[string][]pool.Snapshot
	return out, json.NewDecoder(resp.Body).Decode(&out)
}

// fetchActive reads the active-connections gauge from /metrics ("" if unavailable).
func fetchActive(base, token string) (string, error) {
	resp, err := get(base+"/metrics", token)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	for _, l := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(l, "carom_connections_active "); ok {
			return strings.TrimSpace(v), err
		}
	}
	return "", err
}

func renderPools(w io.Writer, pools map[string][]pool.Snapshot, active string, now time.Time) {
	if active != "" {
		fmt.Fprintf(w, "carom   %s active connections   %s\n\n", active, now.Format("15:04:05"))
	}
	names := make([]string, 0, len(pools))
	for n := range pools {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		fmt.Fprintf(w, "group %s\n", n)
		tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
		fmt.Fprintln(tw, "  UPSTREAM\tSTATE\tACTIVE\tLATENCY\tWEIGHT\t")
		for _, s := range pools[n] {
			lat := "-"
			if s.Latency > 0 {
				lat = s.Latency.Round(100 * time.Microsecond).String()
			}
			note := ""
			if s.OpenUntil != nil {
				if left := s.OpenUntil.Sub(now).Round(time.Second); left > 0 {
					note = "retry in " + left.String()
				} else {
					note = "trial due"
				}
			}
			fmt.Fprintf(tw, "  %s\t%s\t%d\t%s\t%d\t%s\n", s.Upstream, s.State, s.Active, lat, s.Weight, note)
		}
		tw.Flush()
		fmt.Fprintln(w)
	}
}
