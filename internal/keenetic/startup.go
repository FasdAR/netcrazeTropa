package keenetic

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"

	"github.com/FasdAR/netcrazeTropa/internal/app"
	"github.com/noksa/gokeenapi/pkg/gokeenrestapi"
	models "github.com/noksa/gokeenapi/pkg/gokeenrestapimodels"
)

var errExport = errors.New("unrecognized or incomplete startup-config export")

func (c *client) VerifyStartup(ctx context.Context, iface string, want app.Expected) error {
	if err := c.checkScope(iface); err != nil {
		return err
	}
	api, err := gokeenrestapi.Common.GetApiClient()
	if err != nil {
		return safeError(ctx, "startup-config", err)
	}
	// The typed parse helper drops the message array. Keep the export in memory only.
	resp, err := api.R().SetContext(ctx).SetBody([]models.ParseRequest{{Parse: "more startup-config"}}).Post("/rci/")
	if err != nil || !resp.IsSuccess() {
		return safeError(ctx, "read startup-config", err)
	}
	err = verifyExport(resp.Body(), iface, c.alias, want)
	if !errors.Is(err, errExport) {
		return err
	}
	// Some CLI exports omit the final end marker. Only accept that format
	// through the file endpoint, where the original checksum can be verified.
	raw, readErr := c.Startup(ctx)
	if readErr != nil {
		return readErr
	}
	lines := strings.Split(string(raw), "\n")
	if !strings.HasSuffix(strings.TrimSpace(string(raw)), "\nend") {
		lines = append(lines, "end")
	}
	return verifyLines(lines, iface, c.alias, want)
}

func verifyExport(body []byte, iface, alias string, want app.Expected) error {
	var rows []struct {
		Parse struct {
			Message json.RawMessage
			Status  []struct{ Status, Message string }
		}
	}
	if json.Unmarshal(body, &rows) != nil || len(rows) != 1 {
		return errExport
	}
	for _, st := range rows[0].Parse.Status {
		switch strings.ToLower(strings.TrimSpace(st.Status)) {
		case "message", "ok", "info":
		case "error":
			if strings.EqualFold(strings.TrimSuffix(st.Message, "."), "unknown command") {
				return app.ErrStartupUnsupported
			}
			return errors.New("router rejected startup-config export")
		default:
			return errExport
		}
	}
	var lines []string
	msg := rows[0].Parse.Message
	if json.Unmarshal(msg, &lines) != nil {
		var text string
		if json.Unmarshal(msg, &text) != nil {
			return errExport
		}
		lines = strings.Split(text, "\n")
	}
	return verifyLines(lines, iface, alias, want)
}

func verifyLines(lines []string, iface, alias string, want app.Expected) error {
	s, err := parseStartup(lines, iface, alias, want)
	if err != nil {
		return err
	}
	if err := s.compare(want); err != nil {
		return fmt.Errorf("%w: %w", app.ErrSnapshotMismatch, err)
	}
	return nil
}

// Read only the CLI statements managed by this application. Never include a
// raw line in an error: unrelated blocks contain credentials and private keys.
func parseStartup(lines []string, iface, alias string, want app.Expected) (snapshot, error) {
	var s snapshot
	groups := map[string][]string{}
	s.groups = map[string][]string{}
	target := func(v string) bool { return v == iface || alias != "" && v == alias }
	var block, group string
	var header, hasInterface, end bool
	for _, line := range lines {
		text := strings.TrimSpace(line)
		if text == "" {
			continue
		}
		if end {
			return s, errExport
		}
		if strings.HasPrefix(text, "! $$") {
			header = true
			continue
		}
		if text == "end" {
			end = true
			continue
		}
		fields := strings.Fields(text)
		if line[0] != ' ' && line[0] != '\t' {
			block, group = "", ""
			if fields[0] == "interface" && len(fields) >= 2 && target(fields[1]) {
				hasInterface = true
			}
		} else if block == "dns-proxy" && fields[0] == "route" {
			fields = append([]string{"dns-proxy"}, fields...)
		}
		if want.Groups != nil {
			switch fields[0] {
			case "object-group":
				if len(fields) < 2 || fields[1] != "fqdn" {
					continue
				}
				if len(fields) < 3 {
					return s, errExport
				}
				group = fields[2]
				block = "fqdn"
				if len(fields) == 3 {
					continue
				}
				fields = fields[3:]
			case "dns-proxy":
				block = "dns-proxy"
				if len(fields) < 2 || fields[1] != "route" {
					continue
				}
				if len(fields) < 5 || fields[2] != "object-group" {
					return s, errExport
				}
				if target(fields[4]) {
					s.groups[fields[3]] = nil
				}
				continue
			}
			if block == "fqdn" && fields[0] == "include" {
				if len(fields) != 2 {
					return s, errExport
				}
				groups[group] = append(groups[group], strings.ToLower(strings.TrimSuffix(fields[1], ".")))
			}
		}
		if want.Routes != nil && len(fields) >= 2 && fields[0] == "ip" && fields[1] == "route" {
			if len(fields) < 4 {
				return s, errExport
			}
			if !target(fields[3]) && (len(fields) < 5 || !target(fields[4])) {
				continue
			}
			addr, err := netip.ParseAddr(fields[2])
			if err != nil || !addr.Is4() {
				return s, errExport
			}
			bits := 32
			if !target(fields[3]) {
				mask := net.ParseIP(fields[3]).To4()
				ones, n := net.IPMask(mask).Size()
				if n != 32 {
					return s, errExport
				}
				bits = ones
			}
			s.routes = append(s.routes, netip.PrefixFrom(addr, bits).Masked())
		}
	}
	if !header || !hasInterface || !end {
		return s, errExport
	}
	for name := range s.groups {
		s.groups[name] = groups[name]
	}
	return s, nil
}
