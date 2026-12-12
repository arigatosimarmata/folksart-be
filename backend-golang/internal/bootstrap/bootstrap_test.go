package bootstrap

import (
	"io"
	"net"
	"net/http"
	"testing"

	"folksart-be/backend-golang/config"
	"github.com/gofiber/fiber/v2"
)

func testLoopbackIPExtraction(t *testing.T, fcfg fiber.Config, forwardedFor string) string {
	t.Helper()
	app := fiber.New(fcfg)
	app.Get("/ip", func(c *fiber.Ctx) error {
		return c.SendString(c.IP())
	})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen loopback: %v", err)
	}
	defer ln.Close()

	go func() {
		_ = app.Listener(ln)
	}()
	t.Cleanup(func() { _ = app.Shutdown() })

	req, err := http.NewRequest(http.MethodGet, "http://"+ln.Addr().String()+"/ip", nil)
	if err != nil {
		t.Fatal(err)
	}
	if forwardedFor != "" {
		req.Header.Set("X-Forwarded-For", forwardedFor)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET /ip: %v", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return string(raw)
}

func TestBuildFiberConfig_TrustedProxyHonorsForwardedFor(t *testing.T) {
	trustedCfg := BuildFiberConfig(config.Config{
		TrustedProxies: []string{"127.0.0.1/32", "10.42.0.0/16"},
	}, nil)
	if !trustedCfg.EnableTrustedProxyCheck || trustedCfg.ProxyHeader != fiber.HeaderXForwardedFor || !trustedCfg.EnableIPValidation {
		t.Fatalf("unexpected trusted fiber config: %+v", trustedCfg)
	}
	gotTrusted := testLoopbackIPExtraction(t, trustedCfg, "203.0.113.42, 10.42.0.45")
	if gotTrusted != "203.0.113.42" {
		t.Fatalf("expected client IP 203.0.113.42 from trusted proxy, got %q", gotTrusted)
	}

	untrustedCfg := BuildFiberConfig(config.Config{
		TrustedProxies: []string{"10.42.0.0/16"},
	}, nil)
	gotSpoofed := testLoopbackIPExtraction(t, untrustedCfg, "203.0.113.42")
	if gotSpoofed != "127.0.0.1" {
		t.Fatalf("expected untrusted peer IP 127.0.0.1 (ignoring spoofed X-Forwarded-For), got %q", gotSpoofed)
	}

	noProxyCfg := BuildFiberConfig(config.Config{}, nil)
	if noProxyCfg.EnableTrustedProxyCheck || noProxyCfg.ProxyHeader != "" {
		t.Fatalf("expected proxy check disabled when TRUSTED_PROXIES empty: %+v", noProxyCfg)
	}
}
