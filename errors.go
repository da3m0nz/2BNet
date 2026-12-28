package main

import "errors"

// codeError carries a stable code that the UI translates.
type codeError struct {
	code string
	err  error
}

func (e *codeError) Error() string {
	if e.err == nil {
		return e.code
	}
	return e.code + ": " + e.err.Error()
}
func (e *codeError) Unwrap() error { return e.err }

func coded(code string, err error) error { return &codeError{code, err} }

func errorCode(err error) (code, detail string) {
	if err == nil {
		return "", ""
	}
	var ce *codeError
	if errors.As(err, &ce) {
		if ce.err != nil {
			detail = ce.err.Error()
		}
		return ce.code, detail
	}
	return "unknown", err.Error()
}

const (
	errUnreachable = "unreachable"
	errAuth        = "auth"
	errHostKey     = "hostkey"
	errForwarding  = "forwarding"
	errFirewall    = "firewall"
	errTun         = "tun"
	errDNS         = "dns"
	errAdmin       = "admin"
	errInput       = "input"
	errKeychain    = "keychain"
	errBusy        = "busy"
	errDomain      = "domain"
)
