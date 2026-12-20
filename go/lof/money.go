package lof

import (
	"errors"
	"math"
	"math/big"
	"regexp"
	"strconv"
)

// Money is integer kobo (int64) everywhere. There is no float API on purpose.

// ErrOverflow is returned when an amount does not fit in int64.
var ErrOverflow = errors.New("lof: money overflow")

var moneyRe = regexp.MustCompile(`^-?(0|[1-9][0-9]{0,15})(\.[0-9]{1,2})?$`)

// ParseMoney reads "12.30" into 1230 kobo. It rejects floats in scientific form, commas, spaces, and more than two decimals.
func ParseMoney(text string) (int64, error) {
	if !moneyRe.MatchString(text) {
		return 0, errors.New("lof: not a money amount: " + strconv.Quote(text))
	}
	neg := text[0] == '-'
	if neg {
		text = text[1:]
	}
	whole, frac := text, ""
	for i := 0; i < len(text); i++ {
		if text[i] == '.' {
			whole, frac = text[:i], text[i+1:]
			break
		}
	}
	for len(frac) < 2 {
		frac += "0"
	}
	n, err := strconv.ParseInt(whole+frac, 10, 64)
	if err != nil {
		return 0, ErrOverflow
	}
	if neg {
		n = -n
	}
	return n, nil
}

// FormatMoney writes kobo as "12.30".
func FormatMoney(kobo int64) string {
	u := uint64(kobo)
	sign := ""
	if kobo < 0 {
		u = -u
		sign = "-"
	}
	whole, frac := u/100, u%100
	f := strconv.FormatUint(frac, 10)
	if len(f) < 2 {
		f = "0" + f
	}
	return sign + strconv.FormatUint(whole, 10) + "." + f
}

// AddMoney is a checked a+b.
func AddMoney(a, b int64) (int64, error) {
	if (b > 0 && a > math.MaxInt64-b) || (b < 0 && a < math.MinInt64-b) {
		return 0, ErrOverflow
	}
	return a + b, nil
}

// SubMoney is a checked a-b.
func SubMoney(a, b int64) (int64, error) {
	if (b < 0 && a > math.MaxInt64+b) || (b > 0 && a < math.MinInt64+b) {
		return 0, ErrOverflow
	}
	return a - b, nil
}

// Allocate splits total across ratios with the largest remainder method; ties go to the lower index, so the parts
// always add up to total exactly. Ratios must be non-negative and not all zero.
func Allocate(total int64, ratios []int64) ([]int64, error) {
	if len(ratios) == 0 {
		return nil, errors.New("lof: allocate needs at least one ratio")
	}
	sum := new(big.Int)
	for _, r := range ratios {
		if r < 0 {
			return nil, errors.New("lof: ratios must not be negative")
		}
		sum.Add(sum, big.NewInt(r))
	}
	if sum.Sign() == 0 {
		return nil, errors.New("lof: ratios must not all be zero")
	}
	neg := total < 0
	absTotal := new(big.Int).SetInt64(total)
	absTotal.Abs(absTotal)
	parts := make([]*big.Int, len(ratios))
	rems := make([]*big.Int, len(ratios))
	left := new(big.Int).Set(absTotal)
	for i, r := range ratios {
		p := new(big.Int).Mul(absTotal, big.NewInt(r))
		q, m := new(big.Int).QuoRem(p, sum, new(big.Int))
		parts[i], rems[i] = q, m
		left.Sub(left, q)
	}
	for left.Sign() > 0 {
		best := -1
		for i := range rems {
			if best < 0 || rems[i].Cmp(rems[best]) > 0 {
				best = i
			}
		}
		parts[best].Add(parts[best], big.NewInt(1))
		rems[best] = big.NewInt(-1)
		left.Sub(left, big.NewInt(1))
	}
	out := make([]int64, len(parts))
	for i, p := range parts {
		if neg {
			p.Neg(p)
		}
		if !p.IsInt64() {
			return nil, ErrOverflow
		}
		out[i] = p.Int64()
	}
	return out, nil
}

// FeeBps returns amount*bps/10000 rounded half up: (amount*bps+5000)/10000. Amount and bps must not be negative.
func FeeBps(amount, bps int64) (int64, error) {
	if amount < 0 || bps < 0 {
		return 0, errors.New("lof: amount and bps must not be negative")
	}
	v := new(big.Int).Mul(big.NewInt(amount), big.NewInt(bps))
	v.Add(v, big.NewInt(5000))
	v.Quo(v, big.NewInt(10000))
	if !v.IsInt64() {
		return 0, ErrOverflow
	}
	return v.Int64(), nil
}
