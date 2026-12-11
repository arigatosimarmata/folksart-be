package security

import (
	"encoding/base64"
	"encoding/xml"
	"errors"
	"fmt"
	"net/url"
	"strings"

	"github.com/crewjam/saml"
	"github.com/crewjam/saml/samlsp"
)

type SAMLAssertionInfo struct {
	NameID string
	Email  string
	Name   string
}

func samlServiceProvider(entityID, acsURL, metadataXML string) (*saml.ServiceProvider, error) {
	acs, err := url.Parse(acsURL)
	if err != nil || acs.Hostname() == "" || acs.User != nil || acs.Fragment != "" {
		return nil, errors.New("invalid SAML assertion consumer URL")
	}
	loopback := acs.Hostname() == "localhost" || acs.Hostname() == "127.0.0.1" || acs.Hostname() == "::1"
	if acs.Scheme != "https" && !(acs.Scheme == "http" && loopback) {
		return nil, errors.New("SAML assertion consumer URL must use HTTPS")
	}
	if strings.TrimSpace(entityID) == "" {
		return nil, errors.New("SAML service provider entity ID is required")
	}
	md, err := samlsp.ParseMetadata([]byte(metadataXML))
	if err != nil {
		return nil, fmt.Errorf("parse SAML identity provider metadata: %w", err)
	}
	if md.EntityID == "" || len(md.IDPSSODescriptors) == 0 {
		return nil, errors.New("SAML metadata lacks an identity provider entity")
	}
	sp := &saml.ServiceProvider{
		EntityID: entityID, AcsURL: *acs, IDPMetadata: md,
		AuthnNameIDFormat:        saml.EmailAddressNameIDFormat,
		RejectExpiredIDPMetadata: true,
	}
	return sp, nil
}

func BuildSAMLAuthnRequestURL(entityID, acsURL, metadataXML, relayState string) (redirectURL, requestID string, err error) {
	sp, err := samlServiceProvider(entityID, acsURL, metadataXML)
	if err != nil {
		return "", "", err
	}
	idpURL, err := url.Parse(sp.GetSSOBindingLocation(saml.HTTPRedirectBinding))
	if err != nil || idpURL.Scheme != "https" || idpURL.Hostname() == "" || idpURL.User != nil || idpURL.Fragment != "" {
		return "", "", errors.New("SAML metadata must advertise an HTTPS HTTP-Redirect endpoint")
	}
	req, err := sp.MakeAuthenticationRequest(idpURL.String(), saml.HTTPRedirectBinding, saml.HTTPPostBinding)
	if err != nil {
		return "", "", err
	}
	redirect, err := req.Redirect(relayState, sp)
	if err != nil {
		return "", "", err
	}
	return redirect.String(), req.ID, nil
}

func BuildSAMLSPMetadata(entityID, acsURL, metadataXML string) (string, error) {
	sp, err := samlServiceProvider(entityID, acsURL, metadataXML)
	if err != nil {
		return "", err
	}
	data, err := xml.Marshal(sp.Metadata())
	if err != nil {
		return "", err
	}
	return xml.Header + string(data), nil
}

func VerifySAMLResponse(encoded, metadataXML, entityID, acsURL, requestID string) (*SAMLAssertionInfo, error) {
	if requestID == "" {
		return nil, errors.New("SAML request correlation is required")
	}
	sp, err := samlServiceProvider(entityID, acsURL, metadataXML)
	if err != nil {
		return nil, err
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(encoded))
	if err != nil {
		return nil, fmt.Errorf("decode SAML response: %w", err)
	}
	assertion, err := sp.ParseXMLResponse(raw, []string{requestID}, sp.AcsURL)
	if err != nil {
		return nil, err
	}
	if assertion.Subject == nil || assertion.Subject.NameID == nil || strings.TrimSpace(assertion.Subject.NameID.Value) == "" {
		return nil, errors.New("SAML assertion lacks a subject identifier")
	}
	nameID := strings.TrimSpace(assertion.Subject.NameID.Value)
	email, name := nameID, ""
	for _, statement := range assertion.AttributeStatements {
		for _, attr := range statement.Attributes {
			if len(attr.Values) == 0 {
				continue
			}
			switch strings.ToLower(attr.Name) {
			case "email", "mail", "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress":
				email = strings.TrimSpace(attr.Values[0].Value)
			case "name", "displayname", "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name":
				name = strings.TrimSpace(attr.Values[0].Value)
			}
		}
	}
	local, domain, ok := strings.Cut(email, "@")
	if !ok || local == "" || domain == "" || strings.ContainsAny(email, " \r\n\t") || strings.Contains(domain, "@") {
		return nil, errors.New("SAML assertion lacks a valid email")
	}
	if name == "" {
		name = local
	}
	return &SAMLAssertionInfo{NameID: nameID, Email: strings.ToLower(email), Name: name}, nil
}
