package passive

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/url"
	"strconv"
	"strings"
)

var (
	errBadProviderPayload = errors.New("malformed provider response")
)

func decodeStrictJSON(body []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(body))
	if err := dec.Decode(dst); err != nil {
		return errors.Join(errBadProviderPayload, err)
	}
	if dec.More() {
		return errBadProviderPayload
	}
	var trailing any
	if err := dec.Decode(&trailing); err == nil {
		return errBadProviderPayload
	}
	return nil
}

// ShodanAdapter implements bounded passive DNS lookup via netguard.ProviderGet.
type ShodanAdapter struct{}

func (ShodanAdapter) Describe() Descriptor {
	return Descriptor{ID: "discovery.shodan", Provider: "shodan", Class: "passive", Version: "1"}
}

func (ShodanAdapter) Preflight(req Request) (bool, string, error) {
	if req.APIKey == "" {
		return false, "provider_key_missing", nil
	}
	if req.Client == nil {
		return false, "", errors.New("missing netguard client")
	}
	return true, "", nil
}

func (ShodanAdapter) Plan(req Request, page int, _ string) (PlanStep, error) {
	q := url.Values{}
	q.Set("key", req.APIKey)
	q.Set("page", strconv.Itoa(page))
	return PlanStep{
		Path:  "/dns/domain/" + url.PathEscape(req.Target),
		Query: q,
	}, nil
}

func (ShodanAdapter) Execute(ctx context.Context, req Request, step PlanStep) (int, []byte, bool, error) {
	resp, err := req.Client.ProviderGet(ctx, req.Handle, "shodan", step.Path, step.Query, step.Headers)
	if err != nil {
		return 0, nil, false, err
	}
	return resp.Status, resp.Body, resp.Truncated, nil
}

func (ShodanAdapter) Parse(target string, status int, body []byte, truncated bool, remaining int) (ParsedPage, error) {
	if status == 429 {
		return ParsedPage{Partial: true, Reason: "provider_rate_limited"}, nil
	}
	if status != 200 {
		return ParsedPage{}, errBadProviderPayload
	}
	if truncated {
		return ParsedPage{Partial: true, Reason: "provider_limit_reached"}, nil
	}
	var payload struct {
		Domain     string   `json:"domain"`
		Subdomains []string `json:"subdomains"`
		More       bool     `json:"more"`
	}
	if err := decodeStrictJSON(body, &payload); err != nil {
		return ParsedPage{}, err
	}
	var names []string
	hitCap := false
	for _, sub := range payload.Subdomains {
		if len(names) >= remaining {
			hitCap = true
			break
		}
		sub = strings.TrimSpace(sub)
		if sub == "" || sub == "@" {
			names = append(names, target)
			continue
		}
		if strings.Contains(sub, ".") && strings.HasSuffix(strings.ToLower(sub), "."+target) {
			names = append(names, sub)
		} else {
			names = append(names, sub+"."+target)
		}
	}
	return ParsedPage{
		Names:   names,
		HasMore: payload.More && !hitCap,
		Partial: hitCap,
		Reason: func() string {
			if hitCap {
				return "provider_limit_reached"
			}
			return ""
		}(),
	}, nil
}

// CensysAdapter implements bounded passive certificate/host name search via netguard.
type CensysAdapter struct{}

func (CensysAdapter) Describe() Descriptor {
	return Descriptor{ID: "discovery.censys", Provider: "censys", Class: "passive", Version: "1"}
}

func (CensysAdapter) Preflight(req Request) (bool, string, error) {
	if req.APIKey == "" {
		return false, "provider_key_missing", nil
	}
	if req.Client == nil {
		return false, "", errors.New("missing netguard client")
	}
	return true, "", nil
}

func (CensysAdapter) Plan(req Request, _ int, cursor string) (PlanStep, error) {
	q := url.Values{}
	q.Set("q", "services.tls.certificates.leaf_data.names:"+req.Target)
	q.Set("per_page", "100")
	if cursor != "" {
		q.Set("cursor", cursor)
	}
	token := req.APIKey
	if req.APISecret != "" {
		token = req.APIKey + ":" + req.APISecret
	}
	auth := "Bearer " + req.APIKey
	if strings.Contains(token, ":") {
		auth = "Basic " + base64.StdEncoding.EncodeToString([]byte(token))
	}
	return PlanStep{
		Path:    "/api/v2/hosts/search",
		Query:   q,
		Headers: map[string]string{"Authorization": auth},
	}, nil
}

func (CensysAdapter) Execute(ctx context.Context, req Request, step PlanStep) (int, []byte, bool, error) {
	resp, err := req.Client.ProviderGet(ctx, req.Handle, "censys", step.Path, step.Query, step.Headers)
	if err != nil {
		return 0, nil, false, err
	}
	return resp.Status, resp.Body, resp.Truncated, nil
}

func (CensysAdapter) Parse(_ string, status int, body []byte, truncated bool, remaining int) (ParsedPage, error) {
	if status == 429 {
		return ParsedPage{Partial: true, Reason: "provider_rate_limited"}, nil
	}
	if status != 200 {
		return ParsedPage{}, errBadProviderPayload
	}
	if truncated {
		return ParsedPage{Partial: true, Reason: "provider_limit_reached"}, nil
	}
	var payload struct {
		Result struct {
			Hits []struct {
				Names []string `json:"names"`
				DNS   struct {
					Names []string `json:"names"`
				} `json:"dns"`
			} `json:"hits"`
			Links struct {
				Next string `json:"next"`
			} `json:"links"`
		} `json:"result"`
	}
	if err := decodeStrictJSON(body, &payload); err != nil {
		return ParsedPage{}, err
	}
	var names []string
	hitCap := false
	for _, h := range payload.Result.Hits {
		for _, n := range append(append([]string{}, h.Names...), h.DNS.Names...) {
			if len(names) >= remaining {
				hitCap = true
				break
			}
			names = append(names, n)
		}
		if hitCap {
			break
		}
	}
	nextCursor := strings.TrimSpace(payload.Result.Links.Next)
	return ParsedPage{
		Names:      names,
		NextCursor: nextCursor,
		HasMore:    nextCursor != "" && !hitCap,
		Partial:    hitCap,
		Reason: func() string {
			if hitCap {
				return "provider_limit_reached"
			}
			return ""
		}(),
	}, nil
}
