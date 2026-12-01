package apply

import (
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/go-acme/lego/v4/challenge/dns01"
	"github.com/go-acme/lego/v4/log"
	"github.com/miekg/dns"
)

const authoritativeNSError = "could not determine authoritative nameservers"

// 真实 DNS 查询超时。测试里会临时改短。
var dnsQueryTimeout = 10 * time.Second

func authoritativeNSUnknown(err error) bool {
	return err != nil && strings.Contains(err.Error(), authoritativeNSError)
}

// dnsPropagationPreCheck 先走 lego 的权威 NS 检查。
// 根域名是 CNAME 时查不到权威 NS，再改用已配置的递归 DNS 核对 TXT。
func dnsPropagationPreCheck(nameServers []string, ignore bool, maxWait time.Duration) dns01.WrapPreCheckFunc {
	start := time.Now()
	var mu sync.Mutex
	warned := map[string]bool{}

	return func(domain, fqdn, value string, check dns01.PreCheckFunc) (bool, error) {
		ok, err := check(fqdn, value)
		if authoritativeNSUnknown(err) {
			mu.Lock()
			first := !warned[fqdn]
			warned[fqdn] = true
			mu.Unlock()
			if first {
				log.Printf("[WARN] authoritative nameserver lookup failed for %s, fallback to recursive resolvers: %v", fqdn, err)
			}
			ok, err = recursiveTXTVisible(fqdn, value, nameServers)
			if !ignore && err == nil && ok {
				log.Printf("[OK] TXT record for %s is visible on recursive resolvers.", fqdn)
			}
		}
		if !ignore {
			return ok, err
		}

		elapsed := time.Since(start)
		if err != nil {
			log.Printf("[WARN] DNS precheck error for %s: %v", fqdn, err)
			if elapsed >= maxWait {
				log.Printf("[WARN] Precheck error but forcing continue due to timeout for %s", fqdn)
				return true, nil
			}
			return false, nil
		}
		if ok {
			log.Printf("[OK] TXT record for %s is present.", fqdn)
			return true, nil
		}
		if elapsed >= maxWait {
			log.Printf("[WARN] TXT record for %s not found after %v, forcing continue.", fqdn, elapsed)
			return true, nil
		}
		log.Printf("[INFO] TXT record for %s not yet found, waiting... elapsed %v", fqdn, elapsed)
		return false, nil
	}
}

// recursiveTXTVisible 向递归解析器查询 TXT。任一解析器返回预期值即成功；
// 有响应但没有这条记录则继续等待；全部查询失败才返回错误。
func recursiveTXTVisible(fqdn, value string, servers []string) (bool, error) {
	var queryErrs []error
	sawResponse := false
	queried := false
	for _, ns := range servers {
		addr, err := normalizeNameserver(ns)
		if err != nil {
			continue
		}
		queried = true
		records, err := queryTXT(fqdn, addr, 0)
		if err != nil {
			queryErrs = append(queryErrs, err)
			continue
		}
		sawResponse = true
		for _, record := range records {
			if record == value {
				return true, nil
			}
		}
	}
	if !queried {
		return false, fmt.Errorf("no recursive nameservers configured")
	}
	if !sawResponse {
		return false, errors.Join(queryErrs...)
	}
	return false, nil
}

func normalizeNameserver(ns string) (string, error) {
	ns = strings.TrimSpace(ns)
	if ns == "" {
		return "", fmt.Errorf("empty nameserver")
	}
	if _, _, err := net.SplitHostPort(ns); err != nil {
		return net.JoinHostPort(ns, "53"), nil
	}
	return ns, nil
}

func queryTXT(fqdn, ns string, depth int) ([]string, error) {
	msg := new(dns.Msg)
	msg.SetQuestion(dns.Fqdn(fqdn), dns.TypeTXT)
	msg.RecursionDesired = true

	resp, err := exchangeDNS(msg, ns)
	if err != nil {
		return nil, err
	}
	if resp.Rcode == dns.RcodeNameError {
		return nil, nil
	}
	if resp.Rcode != dns.RcodeSuccess {
		return nil, fmt.Errorf("%s returned %s", ns, dns.RcodeToString[resp.Rcode])
	}

	var records []string
	var cname string
	for _, rr := range resp.Answer {
		switch rec := rr.(type) {
		case *dns.TXT:
			records = append(records, strings.Join(rec.Txt, ""))
		case *dns.CNAME:
			if cname == "" {
				cname = rec.Target
			}
		}
	}
	if len(records) == 0 && cname != "" && depth < 5 && !strings.EqualFold(dns.Fqdn(cname), dns.Fqdn(fqdn)) {
		return queryTXT(cname, ns, depth+1)
	}
	return records, nil
}

func exchangeDNS(msg *dns.Msg, ns string) (*dns.Msg, error) {
	client := &dns.Client{Net: "udp", Timeout: dnsQueryTimeout}
	resp, _, err := client.Exchange(msg, ns)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", ns, err)
	}
	if resp != nil && resp.Truncated {
		tcp := &dns.Client{Net: "tcp", Timeout: dnsQueryTimeout}
		resp, _, err = tcp.Exchange(msg, ns)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", ns, err)
		}
	}
	if resp == nil {
		return nil, fmt.Errorf("%s: empty DNS response", ns)
	}
	return resp, nil
}
