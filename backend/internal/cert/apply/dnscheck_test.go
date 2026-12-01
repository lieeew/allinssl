package apply

import (
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestAuthoritativeNSUnknown(t *testing.T) {
	err := errors.New("[zone=jianqiezhushou.com.] could not determine authoritative nameservers")
	if !authoritativeNSUnknown(err) {
		t.Fatal("权威 NS 错误应被识别")
	}
	if authoritativeNSUnknown(errors.New("dns timeout")) {
		t.Fatal("无关错误不应被识别")
	}
	if authoritativeNSUnknown(nil) {
		t.Fatal("nil 不应被识别")
	}
}

func TestRecursiveTXTVisible(t *testing.T) {
	const fqdn = "_acme-challenge.example.com."
	const value = "expected-token"
	addr := startTXTServer(t, map[string]txtFixture{
		fqdn: {txt: []string{value}},
	})

	ok, err := recursiveTXTVisible(fqdn, value, []string{addr})
	if err != nil || !ok {
		t.Fatalf("匹配 TXT: ok=%v err=%v", ok, err)
	}

	ok, err = recursiveTXTVisible(fqdn, "other", []string{addr})
	if err != nil || ok {
		t.Fatalf("TXT 不匹配: ok=%v err=%v", ok, err)
	}

	ok, err = recursiveTXTVisible("_acme-challenge.missing.com.", value, []string{addr})
	if err != nil || ok {
		t.Fatalf("NXDOMAIN: ok=%v err=%v", ok, err)
	}

	ok, err = recursiveTXTVisible(fqdn, value, []string{"", "  "})
	if err == nil || ok {
		t.Fatalf("空解析器: ok=%v err=%v", ok, err)
	}

	prev := dnsQueryTimeout
	dnsQueryTimeout = 200 * time.Millisecond
	t.Cleanup(func() { dnsQueryTimeout = prev })
	ok, err = recursiveTXTVisible(fqdn, value, []string{"127.0.0.1:1", addr})
	if err != nil || !ok {
		t.Fatalf("部分解析器失败: ok=%v err=%v", ok, err)
	}
}

func TestRecursiveTXTUnreachable(t *testing.T) {
	prev := dnsQueryTimeout
	dnsQueryTimeout = 200 * time.Millisecond
	t.Cleanup(func() { dnsQueryTimeout = prev })

	ok, err := recursiveTXTVisible("_acme-challenge.example.com.", "token", []string{"127.0.0.1:1"})
	if err == nil || ok {
		t.Fatalf("不可达解析器: ok=%v err=%v", ok, err)
	}
}

func TestRecursiveTXTFollowsCNAME(t *testing.T) {
	const fqdn = "_acme-challenge.example.com."
	const target = "alias.example.net."
	const value = "expected-token"
	addr := startTXTServer(t, map[string]txtFixture{
		fqdn:   {cname: target},
		target: {txt: []string{value}},
	})

	ok, err := recursiveTXTVisible(fqdn, value, []string{addr})
	if err != nil || !ok {
		t.Fatalf("跟随 CNAME: ok=%v err=%v", ok, err)
	}
}

func TestDNSPropagationPreCheck(t *testing.T) {
	const fqdn = "_acme-challenge.example.com."
	const value = "expected-token"
	addr := startTXTServer(t, map[string]txtFixture{
		fqdn: {txt: []string{value}},
	})
	nsErr := errors.New("[zone=example.com.] could not determine authoritative nameservers")

	pre := dnsPropagationPreCheck([]string{addr}, false, time.Minute)
	ok, err := pre("example.com", fqdn, value, func(gotFQDN, gotValue string) (bool, error) {
		if gotFQDN != fqdn || gotValue != value {
			t.Fatalf("检查参数: %s %s", gotFQDN, gotValue)
		}
		return false, nsErr
	})
	if err != nil || !ok {
		t.Fatalf("回退成功: ok=%v err=%v", ok, err)
	}

	pre = dnsPropagationPreCheck([]string{addr}, false, time.Minute)
	ok, err = pre("example.com", fqdn, "missing", func(string, string) (bool, error) {
		return false, nsErr
	})
	if err != nil || ok {
		t.Fatalf("回退后继续等待: ok=%v err=%v", ok, err)
	}

	pre = dnsPropagationPreCheck([]string{addr}, false, time.Minute)
	ok, err = pre("example.com", fqdn, value, func(string, string) (bool, error) {
		return false, errors.New("dns timeout")
	})
	if ok || err == nil || !strings.Contains(err.Error(), "dns timeout") {
		t.Fatalf("其他错误应原样返回: ok=%v err=%v", ok, err)
	}

	pre = dnsPropagationPreCheck([]string{addr}, false, time.Minute)
	ok, err = pre("example.com", fqdn, value, func(string, string) (bool, error) {
		return true, nil
	})
	if err != nil || !ok {
		t.Fatalf("权威检查成功: ok=%v err=%v", ok, err)
	}

	pre = dnsPropagationPreCheck([]string{addr}, true, time.Hour)
	ok, err = pre("example.com", fqdn, value, func(string, string) (bool, error) {
		return false, nil
	})
	if err != nil || ok {
		t.Fatalf("忽略检查在超时前应继续等待: ok=%v err=%v", ok, err)
	}

	pre = dnsPropagationPreCheck([]string{addr}, true, 0)
	ok, err = pre("example.com", fqdn, value, func(string, string) (bool, error) {
		return false, errors.New("dns timeout")
	})
	if err != nil || !ok {
		t.Fatalf("忽略检查超时后应继续: ok=%v err=%v", ok, err)
	}

	pre = dnsPropagationPreCheck([]string{addr}, true, time.Hour)
	ok, err = pre("example.com", fqdn, value, func(string, string) (bool, error) {
		return false, nsErr
	})
	if err != nil || !ok {
		t.Fatalf("忽略检查在回退命中 TXT 后应继续: ok=%v err=%v", ok, err)
	}
}

type txtFixture struct {
	txt   []string
	cname string
}

func startTXTServer(t *testing.T, records map[string]txtFixture) string {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })

	go func() {
		buf := make([]byte, 1500)
		for {
			n, addr, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			var req dns.Msg
			if err := req.Unpack(buf[:n]); err != nil || len(req.Question) == 0 {
				continue
			}
			resp := new(dns.Msg)
			resp.SetReply(&req)
			q := req.Question[0]
			fix, ok := records[q.Name]
			if !ok {
				resp.Rcode = dns.RcodeNameError
			} else {
				if fix.cname != "" {
					resp.Answer = append(resp.Answer, &dns.CNAME{
						Hdr:    dns.RR_Header{Name: q.Name, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 60},
						Target: dns.Fqdn(fix.cname),
					})
				}
				for _, txt := range fix.txt {
					resp.Answer = append(resp.Answer, &dns.TXT{
						Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 60},
						Txt: []string{txt},
					})
				}
			}
			packed, err := resp.Pack()
			if err != nil {
				continue
			}
			_, _ = conn.WriteTo(packed, addr)
		}
	}()

	return conn.LocalAddr().String()
}
