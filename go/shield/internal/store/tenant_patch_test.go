package store

import (
	"errors"
	"testing"
)

func f(v float64) *float64 { return &v }
func i(v int) *int         { return &v }
func i64(v int64) *int64   { return &v }
func b(v bool) *bool       { return &v }

func TestPatchPolicy(t *testing.T) {
	base := TenantPolicy{ModerationWarn: 2.0, ModerationBlock: 4.0, RejectPoisoned: true}

	// A nil field leaves the base value.
	got, err := patchPolicy(base, PolicyPatch{ModerationWarn: f(1.5)})
	if err != nil || got.ModerationWarn != 1.5 || got.ModerationBlock != 4.0 || !got.RejectPoisoned {
		t.Fatalf("partial patch wrong: %+v %v", got, err)
	}

	// warn above block is clamped down to block, so blocking can never be disabled.
	got, err = patchPolicy(base, PolicyPatch{ModerationWarn: f(5.0), ModerationBlock: f(4.0)})
	if err != nil || got.ModerationWarn != 4.0 {
		t.Fatalf("clamp wrong: %+v %v", got, err)
	}

	// A non-positive threshold is refused with the Java message.
	if _, err := patchPolicy(base, PolicyPatch{ModerationBlock: f(0)}); !errors.Is(err, ErrPolicyThreshold) {
		t.Fatalf("want ErrPolicyThreshold, got %v", err)
	}
}

func TestPatchQuota(t *testing.T) {
	base := TenantQuota{RequestsPerMinute: 120, TokensPerMinute: 100000}

	// Zero is applied as written: it cuts the tenant off.
	got, err := patchQuota(base, QuotaPatch{RequestsPerMinute: i(0)})
	if err != nil || got.RequestsPerMinute != 0 || got.TokensPerMinute != 100000 {
		t.Fatalf("zero patch wrong: %+v %v", got, err)
	}

	// A nil field leaves the base value.
	got, _ = patchQuota(base, QuotaPatch{TokensPerMinute: i64(5000)})
	if got.RequestsPerMinute != 120 || got.TokensPerMinute != 5000 {
		t.Fatalf("partial patch wrong: %+v", got)
	}

	// A negative value is refused with the Java message.
	if _, err := patchQuota(base, QuotaPatch{RequestsPerMinute: i(-1)}); !errors.Is(err, ErrQuotaNegative) {
		t.Fatalf("want ErrQuotaNegative, got %v", err)
	}
}
