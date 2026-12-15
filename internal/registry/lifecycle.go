package registry

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/vuon9/kho/internal/image"
)

func (c *Client) lifeBase() string {
	if c.LifeBase != "" {
		return c.LifeBase
	}
	return LifeURL
}

type lifecycleCycle struct {
	Cycle  string          `json:"cycle"`
	EOL    json.RawMessage `json:"eol"`
	Latest string          `json:"latest"`
}

func (c *Client) Life(ctx context.Context, r image.Ref) (image.Life, error) {
	return c.LifeFor(ctx, r.Product(), r.Cycle())
}

// A product or cycle the lifecycle page does not know gets a zero Life, so
// nothing is claimed.
func (c *Client) LifeFor(ctx context.Context, product, cycle string) (image.Life, error) {
	if product == "" || cycle == "" {
		return image.Life{}, nil
	}
	key := "life:" + product + "/" + cycle
	if c.Cache != nil && !c.skipCache() {
		if _, life, ok := c.Cache.Get(key); ok {
			return life, nil
		}
	}
	cycles, err := c.cycles(ctx, product)
	if err != nil {
		return image.Life{}, err
	}
	life := lifeFromCycles(cycles, cycle, time.Now())
	if c.Cache != nil {
		c.Cache.PutLife(key, life)
	}
	return life, nil
}

// LifeForVersion finds the cycle an installed version belongs to. A cycle can
// be shorter or longer than the usual major.minor: endoflife.date lists Deno
// 1.x as "1", and Ruby 2.0.0 as "2.0.0".
func (c *Client) LifeForVersion(ctx context.Context, product, version string, refresh bool) (image.Life, error) {
	version = strings.TrimPrefix(strings.TrimSpace(version), "v")
	if product == "" || version == "" {
		return image.Life{}, nil
	}
	key := "life:" + product + "/@" + version
	if c.Cache != nil && !refresh && !c.skipCache() {
		if _, life, ok := c.Cache.Get(key); ok {
			return life, nil
		}
	}
	cycles, err := c.cycles(ctx, product)
	if err != nil {
		return image.Life{}, err
	}
	cycle := matchCycle(cycles, version)
	life := lifeFromCycles(cycles, cycle, time.Now())
	if c.Cache != nil {
		c.Cache.PutLife(key, life)
		if cycle != "" {
			c.Cache.PutLife("life:"+product+"/"+cycle, life)
		}
	}
	return life, nil
}

func (c *Client) cycles(ctx context.Context, product string) ([]lifecycleCycle, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.lifeBase()+"/api/"+product+".json", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", userAgent)
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("endoflife.date answered %d for %s", resp.StatusCode, product)
	}
	var cycles []lifecycleCycle
	if err := json.NewDecoder(resp.Body).Decode(&cycles); err != nil {
		return nil, err
	}
	return cycles, nil
}

func lifeFromCycles(cycles []lifecycleCycle, cycle string, now time.Time) image.Life {
	life := image.Life{Cycle: cycle}
	for _, c := range cycles {
		if c.Cycle != cycle {
			continue
		}
		life.Latest = c.Latest
		life.EOL, life.Ended = parseEOL(c.EOL)
		life.Found = true
		break
	}
	life.Supported = newestSupported(cycles, now)
	return life
}

func matchCycle(cycles []lifecycleCycle, version string) string {
	parts := strings.Split(version, ".")
	best, bestParts := "", 0
	for _, c := range cycles {
		cp := strings.Split(c.Cycle, ".")
		if len(cp) > len(parts) || len(cp) < bestParts {
			continue
		}
		matches := true
		for i := range cp {
			if !sameNumber(cp[i], parts[i]) {
				matches = false
				break
			}
		}
		if matches {
			best, bestParts = c.Cycle, len(cp)
		}
	}
	return best
}

func sameNumber(a, b string) bool {
	an, aerr := strconv.Atoi(a)
	bn, berr := strconv.Atoi(b)
	if aerr == nil && berr == nil {
		return an == bn
	}
	return a == b
}

// endoflife.date writes eol as a date, or false while the line is still supported.
func parseEOL(raw json.RawMessage) (time.Time, bool) {
	s := strings.Trim(strings.TrimSpace(string(raw)), `"`)
	if s == "true" {
		return time.Time{}, true
	}
	if s == "" || s == "false" || s == "null" {
		return time.Time{}, false
	}
	for _, layout := range []string{"2006-01-02", "2006-01"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t, false
		}
	}
	return time.Time{}, false
}

func newestSupported(cycles []lifecycleCycle, now time.Time) string {
	best := ""
	for _, c := range cycles {
		eol, ended := parseEOL(c.EOL)
		if ended || (!eol.IsZero() && !eol.After(now)) {
			continue
		}
		if best == "" || cycleGreater(c.Cycle, best) {
			best = c.Cycle
		}
	}
	return best
}

func cycleGreater(a, b string) bool {
	if a == b {
		return false
	}
	as, bs := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < len(as) || i < len(bs); i++ {
		if i >= len(as) {
			return false
		}
		if i >= len(bs) {
			return true
		}
		if c := cyclePart(as[i], bs[i]); c != 0 {
			return c > 0
		}
	}
	return a > b
}

func cyclePart(a, b string) int {
	an, aerr := strconv.Atoi(a)
	bn, berr := strconv.Atoi(b)
	if aerr == nil && berr == nil {
		return an - bn
	}
	return strings.Compare(a, b)
}
