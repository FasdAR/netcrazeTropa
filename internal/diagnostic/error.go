// Package diagnostic keeps potentially sensitive causes out of normal CLI errors.
package diagnostic

import (
	"errors"
	"fmt"
)

type detailedError struct {
	safe, cause error
}

func (e *detailedError) Error() string { return e.safe.Error() }
func (e *detailedError) Unwrap() error { return e.safe }

// WithDetail exposes only safe to normal formatting and errors.Is/As.
func WithDetail(safe, cause error) error {
	if cause == nil {
		return safe
	}
	return &detailedError{safe: safe, cause: cause}
}

// Reveal appends the original cause only when the caller opts into sensitive output.
func Reveal(err error) error {
	var detail *detailedError
	if !errors.As(err, &detail) {
		return err
	}
	return fmt.Errorf("%w\nDetail: %v", err, detail.cause)
}
