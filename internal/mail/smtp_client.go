package mail

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	stdmail "net/mail"
	"time"

	gomail "github.com/wneessen/go-mail"
)

var (
	ErrNilMessage            = errors.New("mail: message is nil")
	ErrMissingFromAddress    = errors.New("mail: message requires a from address")
	ErrMissingRecipients     = errors.New("mail: message requires at least one recipient")
	ErrEmptyBody             = errors.New("mail: message requires a text or HTML body")
	ErrAttachmentMissingData = errors.New("mail: attachment data is empty")
)

type TLSPolicy = gomail.TLSPolicy

const (
	TLSMandatory     TLSPolicy = gomail.TLSMandatory
	TLSOpportunistic TLSPolicy = gomail.TLSOpportunistic
	NoTLS            TLSPolicy = gomail.NoTLS
)

type SMTPAuthType = gomail.SMTPAuthType

const (
	SMTPAuthAutoDiscover    SMTPAuthType = gomail.SMTPAuthAutoDiscover
	SMTPAuthCramMD5         SMTPAuthType = gomail.SMTPAuthCramMD5
	SMTPAuthCustom          SMTPAuthType = gomail.SMTPAuthCustom
	SMTPAuthLogin           SMTPAuthType = gomail.SMTPAuthLogin
	SMTPAuthLoginNoEnc      SMTPAuthType = gomail.SMTPAuthLoginNoEnc
	SMTPAuthNoAuth          SMTPAuthType = gomail.SMTPAuthNoAuth
	SMTPAuthPlain           SMTPAuthType = gomail.SMTPAuthPlain
	SMTPAuthPlainNoEnc      SMTPAuthType = gomail.SMTPAuthPlainNoEnc
	SMTPAuthXOAUTH2         SMTPAuthType = gomail.SMTPAuthXOAUTH2
	SMTPAuthSCRAMSHA1       SMTPAuthType = gomail.SMTPAuthSCRAMSHA1
	SMTPAuthSCRAMSHA1PLUS   SMTPAuthType = gomail.SMTPAuthSCRAMSHA1PLUS
	SMTPAuthSCRAMSHA256     SMTPAuthType = gomail.SMTPAuthSCRAMSHA256
	SMTPAuthSCRAMSHA256PLUS SMTPAuthType = gomail.SMTPAuthSCRAMSHA256PLUS
)

// SMTPClientConfig captures the knobs needed to configure the go-mail Client.
type SMTPClientConfig struct {
	Host         string
	Port         int
	Username     string
	Password     string
	Timeout      time.Duration
	UseSSL       bool
	TLSPolicy    TLSPolicy
	AuthType     SMTPAuthType
	DebugLogging bool
	LogAuthData  bool
	HELO         string
	Options      []gomail.Option
}

type SMTPClient struct {
	client *gomail.Client
}

// NewSMTPClient builds a MailClient implementation backed by go-mail.
func NewSMTPClient(cfg SMTPClientConfig) (MailClient, error) {
	if cfg.Host == "" {
		return nil, errors.New("mail: SMTP host is required")
	}

	opts := buildClientOptions(cfg)
	client, err := gomail.NewClient(cfg.Host, opts...)
	if err != nil {
		return nil, fmt.Errorf("mail: failed to create SMTP client: %w", err)
	}

	return &SMTPClient{client: client}, nil
}

func (s *SMTPClient) Send(ctx context.Context, msg *Message) error {
	goMsg, err := convertMessage(msg)
	if err != nil {
		return err
	}

	return s.client.DialAndSendWithContext(safeContext(ctx), goMsg)
}

func (s *SMTPClient) SendBulk(ctx context.Context, msgs []*Message) error {
	if len(msgs) == 0 {
		return nil
	}

	goMsgs := make([]*gomail.Msg, 0, len(msgs))

	for i, msg := range msgs {
		goMsg, err := convertMessage(msg)
		if err != nil {
			return fmt.Errorf("mail: failed to build message %d: %w", i, err)
		}
		goMsgs = append(goMsgs, goMsg)
	}

	return s.client.DialAndSendWithContext(safeContext(ctx), goMsgs...)
}

func (s *SMTPClient) HealthCheck(ctx context.Context) error {
	smtpClient, err := s.client.DialToSMTPClientWithContext(safeContext(ctx))

	if err != nil {
		return fmt.Errorf("mail: health check dial failed: %w", err)
	}

	return s.client.CloseWithSMTPClient(smtpClient)
}

func (s *SMTPClient) Close() error {
	return s.client.Close()
}

func buildClientOptions(cfg SMTPClientConfig) []gomail.Option {
	opts := make([]gomail.Option, 0, 8)

	if cfg.Port > 0 {
		opts = append(opts, gomail.WithPort(cfg.Port))
	}

	if cfg.Timeout > 0 {
		opts = append(opts, gomail.WithTimeout(cfg.Timeout))
	}

	if cfg.UseSSL {
		opts = append(opts, gomail.WithSSL())
	}

	if cfg.TLSPolicy != 0 {
		opts = append(opts, gomail.WithTLSPolicy(cfg.TLSPolicy))
	}

	if cfg.HELO != "" {
		opts = append(opts, gomail.WithHELO(cfg.HELO))
	}

	if cfg.DebugLogging {
		opts = append(opts, gomail.WithDebugLog())
	}

	if cfg.LogAuthData {
		opts = append(opts, gomail.WithLogAuthData())
	}

	if cfg.Username != "" {
		opts = append(opts, gomail.WithUsername(cfg.Username))
	}

	if cfg.Password != "" {
		opts = append(opts, gomail.WithPassword(cfg.Password))
	}

	if cfg.AuthType != "" || cfg.Username != "" || cfg.Password != "" {
		authType := cfg.AuthType
		if authType == "" {
			authType = gomail.SMTPAuthAutoDiscover
		}
		opts = append(opts, gomail.WithSMTPAuth(authType))
	}

	if len(cfg.Options) > 0 {
		opts = append(opts, cfg.Options...)
	}

	return opts
}

func convertMessage(msg *Message) (*gomail.Msg, error) {
	if msg == nil {
		return nil, ErrNilMessage
	}

	goMsg := gomail.NewMsg()

	if err := applyFromAddress(goMsg, msg.From); err != nil {
		return nil, err
	}

	if msg.ReplyTo != nil {
		if err := applyReplyTo(goMsg, *msg.ReplyTo); err != nil {
			return nil, err
		}
	}

	recipientCount := 0
	toCount, err := applyAddressHeader(goMsg, gomail.HeaderTo, msg.To)
	if err != nil {
		return nil, err
	}

	recipientCount += toCount
	ccCount, err := applyAddressHeader(goMsg, gomail.HeaderCc, msg.Cc)
	if err != nil {
		return nil, err
	}

	recipientCount += ccCount
	bccCount, err := applyAddressHeader(goMsg, gomail.HeaderBcc, msg.Bcc)

	if err != nil {
		return nil, err
	}

	recipientCount += bccCount
	if recipientCount == 0 {
		return nil, ErrMissingRecipients
	}

	if msg.Subject != "" {
		goMsg.Subject(msg.Subject)
	}

	if err := applyBodies(goMsg, msg.TextBody, msg.HTMLBody); err != nil {
		return nil, err
	}

	applyHeaders(goMsg, msg.Headers)
	for i, attachment := range msg.Attachments {
		if err := addAttachment(goMsg, i, attachment); err != nil {
			return nil, err
		}
	}

	return goMsg, nil
}

func applyFromAddress(msg *gomail.Msg, addr Address) error {
	if addr.Email == "" {
		return ErrMissingFromAddress
	}

	if addr.Name != "" {
		return msg.FromFormat(addr.Name, addr.Email)
	}

	return msg.From(addr.Email)
}

func applyReplyTo(msg *gomail.Msg, addr Address) error {
	if addr.Email == "" {
		return errors.New("mail: reply-to address requires an email")
	}

	return msg.ReplyTo(formatAddress(addr))
}

func applyAddressHeader(msg *gomail.Msg, header gomail.AddrHeader, addrs []Address) (int, error) {
	if len(addrs) == 0 {
		return 0, nil
	}

	formatted := make([]string, 0, len(addrs))

	for _, addr := range addrs {
		if addr.Email == "" {
			return 0, fmt.Errorf("mail: address missing email for header %s", header)
		}
		formatted = append(formatted, formatAddress(addr))
	}

	return len(formatted), msg.SetAddrHeader(header, formatted...)
}

func formatAddress(addr Address) string {
	mailAddr := stdmail.Address{Name: addr.Name, Address: addr.Email}

	return mailAddr.String()
}

func applyBodies(msg *gomail.Msg, textBody, htmlBody string) error {
	switch {
	case textBody != "" && htmlBody != "":
		msg.SetBodyString(gomail.TypeTextPlain, textBody)
		msg.AddAlternativeString(gomail.TypeTextHTML, htmlBody)
	case htmlBody != "":
		msg.SetBodyString(gomail.TypeTextHTML, htmlBody)
	case textBody != "":
		msg.SetBodyString(gomail.TypeTextPlain, textBody)
	default:
		return ErrEmptyBody
	}

	return nil
}

func applyHeaders(msg *gomail.Msg, headers map[string]string) {
	for key, value := range headers {
		if key == "" || value == "" {
			continue
		}

		msg.SetGenHeader(gomail.Header(key), value)
	}
}

func addAttachment(msg *gomail.Msg, idx int, attachment Attachment) error {
	if len(attachment.Data) == 0 {
		return ErrAttachmentMissingData
	}

	filename := attachment.Filename
	if filename == "" {
		filename = fmt.Sprintf("attachment-%d", idx+1)
	}

	reader := bytes.NewReader(attachment.Data)
	opts := []gomail.FileOption{gomail.WithFileName(filename)}
	if attachment.ContentType != "" {
		opts = append(opts, gomail.WithFileContentType(gomail.ContentType(attachment.ContentType)))
	}

	if attachment.InlineCID != "" {
		opts = append(opts, gomail.WithFileContentID(attachment.InlineCID))
		msg.EmbedReadSeeker(filename, reader, opts...)
		return nil
	}

	msg.AttachReadSeeker(filename, reader, opts...)

	return nil
}

func safeContext(ctx context.Context) context.Context {
	if ctx == nil {
		return context.Background()
	}

	return ctx
}
