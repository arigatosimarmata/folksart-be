package clients

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
)

const resendEmailURL = "https://api.resend.com/emails"

func (c *FailoverOTPClient) sendResend(ctx context.Context, destination, code, purpose string) error {
	var subject string
	switch purpose {
	case "register":
		subject = "Verifikasi akun FolksArt"
	case "password_reset":
		subject = "Atur ulang kata sandi FolksArt"
	case "contact_change_email":
		subject = "Verifikasi alamat email baru FolksArt"
	default:
		return errors.New("unsupported email OTP purpose")
	}
	return c.sendResendEmail(ctx, destination, subject, "Kode verifikasi FolksArt Anda: "+code+". Jangan bagikan kode ini kepada siapa pun.", "")
}

func (c *FailoverOTPClient) sendResendEmail(ctx context.Context, destination, subject, message, idempotencyKey string) error {
	body, err := json.Marshal(struct {
		From    string   `json:"from"`
		To      []string `json:"to"`
		Subject string   `json:"subject"`
		Text    string   `json:"text"`
	}{
		From:    c.resendFrom,
		To:      []string{destination},
		Subject: subject,
		Text:    message,
	})
	if err != nil {
		return err
	}
	return c.dispatch(ctx, resendEmailURL, c.resendAPIKey, body, idempotencyKey, func(resp *http.Response) error {
		var accepted struct {
			ID string `json:"id"`
		}
		if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<10)).Decode(&accepted); err != nil || accepted.ID == "" {
			return errors.New("resend response missing message ID")
		}
		return nil
	})
}
