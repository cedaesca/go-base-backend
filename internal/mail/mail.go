package mail

import (
	"context"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/bodibly/server/internal/utils"
)

type MailClient interface {
	Send(ctx context.Context, msg *Message) error
	SendBulk(ctx context.Context, msgs []*Message) error
	HealthCheck(ctx context.Context) error
	Close() error
}

type Message struct {
	From        Address
	ReplyTo     *Address
	To          []Address
	Cc          []Address
	Bcc         []Address
	Subject     string
	TextBody    string
	HTMLBody    string
	Headers     map[string]string
	Attachments []Attachment
}

type Address struct {
	Name  string
	Email string
}

type Attachment struct {
	Filename    string
	ContentType string
	Data        []byte
	InlineCID   string
}

const (
	SMTP_DRIVER = "SMTP"
)

var (
	AppFromEmail     = os.Getenv("MAIL_FROM")
	AppFromEmailName = os.Getenv("MAIL_FROM_NAME")
)

func NewClientFromEnv() (MailClient, error) {
	driver := strings.ToUpper(strings.TrimSpace(os.Getenv("MAIL_DRIVER")))
	if driver == "" {
		return nil, fmt.Errorf("MAIL_DRIVER is not set")
	}

	switch driver {
	case SMTP_DRIVER:
		cfg, err := smtpConfigFromEnv()
		if err != nil {
			return nil, err
		}
		return NewSMTPClient(cfg)
	default:
		return nil, fmt.Errorf("unsupported MAIL_DRIVER %q", driver)
	}
}

func smtpConfigFromEnv() (SMTPClientConfig, error) {
	cfg := SMTPClientConfig{}

	cfg.Host = strings.TrimSpace(os.Getenv("SMTP_HOST"))
	if cfg.Host == "" {
		return cfg, fmt.Errorf("SMTP_HOST is required when MAIL_DRIVER=SMTP")
	}

	portValue := strings.TrimSpace(os.Getenv("SMTP_PORT"))
	if portValue == "" {
		portValue = "587"
	}

	port, err := strconv.Atoi(portValue)
	if err != nil {
		return cfg, fmt.Errorf("invalid SMTP_PORT value %q: %w", portValue, err)
	}

	cfg.Port = port

	if timeoutValue := strings.TrimSpace(os.Getenv("SMTP_TIMEOUT_SECONDS")); timeoutValue != "" {
		seconds, err := strconv.Atoi(timeoutValue)
		if err != nil {
			return cfg, fmt.Errorf("invalid SMTP_TIMEOUT_SECONDS value %q: %w", timeoutValue, err)
		}
		cfg.Timeout = time.Duration(seconds) * time.Second
	}

	cfg.Username = os.Getenv("SMTP_USERNAME")
	cfg.Password = os.Getenv("SMTP_PASSWORD")
	cfg.HELO = os.Getenv("SMTP_HELO")
	cfg.UseSSL = utils.EnvIsTruthy("SMTP_USE_SSL")
	cfg.DebugLogging = utils.EnvIsTruthy("SMTP_DEBUG")
	cfg.LogAuthData = utils.EnvIsTruthy("SMTP_LOG_AUTH")
	cfg.TLSPolicy = TLSOpportunistic

	if policy := strings.ToUpper(strings.TrimSpace(os.Getenv("SMTP_TLS_POLICY"))); policy != "" {
		switch policy {
		case "MANDATORY":
			cfg.TLSPolicy = TLSMandatory
		case "OPPORTUNISTIC":
			cfg.TLSPolicy = TLSOpportunistic
		case "NOTLS", "NONE":
			cfg.TLSPolicy = NoTLS
		default:
			return cfg, fmt.Errorf("invalid SMTP_TLS_POLICY value %q", policy)
		}
	}

	if auth := strings.ToUpper(strings.TrimSpace(os.Getenv("SMTP_AUTH"))); auth != "" {
		switch auth {
		case "NOAUTH", "NONE":
			cfg.AuthType = SMTPAuthNoAuth
		case "AUTO", "AUTODISCOVER", "AUTODISC":
			cfg.AuthType = SMTPAuthAutoDiscover
		case "PLAIN":
			cfg.AuthType = SMTPAuthPlain
		case "PLAIN_NOENC", "PLAINNOENC":
			cfg.AuthType = SMTPAuthPlainNoEnc
		case "LOGIN":
			cfg.AuthType = SMTPAuthLogin
		case "LOGIN_NOENC", "LOGINNOENC":
			cfg.AuthType = SMTPAuthLoginNoEnc
		case "CRAMMD5":
			cfg.AuthType = SMTPAuthCramMD5
		case "XOAUTH2":
			cfg.AuthType = SMTPAuthXOAUTH2
		case "SCRAMSHA1":
			cfg.AuthType = SMTPAuthSCRAMSHA1
		case "SCRAMSHA1PLUS":
			cfg.AuthType = SMTPAuthSCRAMSHA1PLUS
		case "SCRAMSHA256":
			cfg.AuthType = SMTPAuthSCRAMSHA256
		case "SCRAMSHA256PLUS":
			cfg.AuthType = SMTPAuthSCRAMSHA256PLUS
		default:
			return cfg, fmt.Errorf("invalid SMTP_AUTH value %q", auth)
		}
	}

	return cfg, nil
}
