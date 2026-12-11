package security

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/xml"
	"math/big"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/crewjam/saml"
)

func TestSAMLValidatesSignedResponseAndRequestBinding(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	idp := &saml.IdentityProvider{
		Key: key, Certificate: cert,
		MetadataURL: url.URL{Scheme: "https", Host: "idp.example.test", Path: "/metadata"},
		SSOURL:      url.URL{Scheme: "https", Host: "idp.example.test", Path: "/sso"},
	}
	metadata, err := xml.Marshal(idp.Metadata())
	if err != nil {
		t.Fatal(err)
	}

	const entityID = "urn:folksart:test:sp"
	const acs = "https://folksart.example.test/bff/sso/saml/acs"
	redirect, requestID, err := BuildSAMLAuthnRequestURL(entityID, acs, string(metadata), "fixture-relay")
	if err != nil {
		t.Fatal(err)
	}
	req, err := saml.NewIdpAuthnRequest(idp, httptest.NewRequest("GET", redirect, nil))
	if err != nil {
		t.Fatal(err)
	}
	if err := xml.Unmarshal(req.RequestBuffer, &req.Request); err != nil {
		t.Fatal(err)
	}
	if req.Request.ID != requestID || req.RelayState != "fixture-relay" {
		t.Fatal("request ID or relay state did not round trip")
	}
	sp, err := samlServiceProvider(entityID, acs, string(metadata))
	if err != nil {
		t.Fatal(err)
	}
	req.ServiceProviderMetadata = sp.Metadata()
	req.SPSSODescriptor = &req.ServiceProviderMetadata.SPSSODescriptors[0]
	req.ACSEndpoint = &req.SPSSODescriptor.AssertionConsumerServices[0]
	session := &saml.Session{
		ID: "fixture-session", NameID: "tester@example.test", UserEmail: "tester@example.test",
		UserName: "tester@example.test", CreateTime: now, ExpireTime: now.Add(time.Minute),
	}
	if err := (saml.DefaultAssertionMaker{}).MakeAssertion(req, session); err != nil {
		t.Fatal(err)
	}
	form, err := req.PostBinding()
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := base64.StdEncoding.DecodeString(form.SAMLResponse)
	if err != nil {
		t.Fatal(err)
	}
	raw := string(decoded)
	for _, tc := range []struct {
		name, raw, entity, acs, request string
		accept                          bool
	}{
		{"signed", raw, entityID, acs, requestID, true},
		{"different request", raw, entityID, acs, "unrelated-request", false},
		{"different audience", raw, "urn:other:sp", acs, requestID, false},
		{"different destination", raw, entityID, acs + "/other", requestID, false},
		{"altered assertion", strings.ReplaceAll(raw, "tester@example.test", "different@example.test"), entityID, acs, requestID, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			payload := base64.StdEncoding.EncodeToString([]byte(tc.raw))
			identity, err := VerifySAMLResponse(payload, string(metadata), tc.entity, tc.acs, tc.request)
			if tc.accept {
				if err != nil || identity.Email != "tester@example.test" {
					t.Fatalf("expected verified identity, got %+v (%v)", identity, err)
				}
			} else if err == nil {
				t.Fatal("expected response to be rejected")
			}
		})
	}
}
