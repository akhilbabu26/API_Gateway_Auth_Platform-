package mail

import (
	"context"
	"fmt"
	"log"
	"net/smtp"
)

// Mailer defines transactional email dispatching.
type Mailer interface {
	SendVerificationCode(ctx context.Context, email, code string) error
	SendPasswordResetCode(ctx context.Context, email, code string) error
}

// LogMailer simulates email dispatch by logging to standard output.
type LogMailer struct{}

// NewLogMailer creates a new LogMailer.
func NewLogMailer() *LogMailer {
	return &LogMailer{}
}

// SendVerificationCode logs the registration verification email.
func (m *LogMailer) SendVerificationCode(ctx context.Context, email, code string) error {
	log.Printf("\n[SIMULATED EMAIL] ✉️ Sender: noreply@apigateway.com | Recipient: %s\n"+
		"Subject: Verify your Account\n"+
		"Body: Welcome to API Gateway & Auth Platform! Your verification OTP code is: %s\n"+
		"Note: This code expires in 5 minutes.\n", email, code)
	return nil
}

// SendPasswordResetCode logs the password reset email.
func (m *LogMailer) SendPasswordResetCode(ctx context.Context, email, code string) error {
	log.Printf("\n[SIMULATED EMAIL] ✉️ Sender: security@apigateway.com | Recipient: %s\n"+
		"Subject: Reset your Password\n"+
		"Body: A password reset request was received. Your reset OTP code is: %s\n"+
		"Note: This code expires in 5 minutes.\n", email, code)
	return nil
}

// SMTPMailer sends real transactional OTP emails via SMTP.
type SMTPMailer struct {
	host string
	port string
	user string
	pass string
	from string
}

// NewSMTPMailer creates a new SMTPMailer.
func NewSMTPMailer(host, port, user, pass, from string) *SMTPMailer {
	if port == "" {
		port = "587"
	}
	if from == "" {
		from = user
	}
	return &SMTPMailer{host: host, port: port, user: user, pass: pass, from: from}
}

func (m *SMTPMailer) send(to, subject, body string) error {
	addr := fmt.Sprintf("%s:%s", m.host, m.port)
	auth := smtp.PlainAuth("", m.user, m.pass, m.host)
	msg := fmt.Sprintf("From: %s\r\nTo: %s\r\nSubject: %s\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\n%s", m.from, to, subject, body)
	return smtp.SendMail(addr, auth, m.from, []string{to}, []byte(msg))
}

func (m *SMTPMailer) SendVerificationCode(_ context.Context, email, code string) error {
	body := fmt.Sprintf("Welcome to API Gateway & Auth Platform!\n\nYour verification OTP code is: %s\n\nThis code expires in 5 minutes.", code)
	return m.send(email, "Verify your Account", body)
}

func (m *SMTPMailer) SendPasswordResetCode(_ context.Context, email, code string) error {
	body := fmt.Sprintf("Your password reset OTP code is: %s\n\nThis code expires in 5 minutes.", code)
	return m.send(email, "Password Reset Request", body)
}
