package lof

import (
	"errors"
	"regexp"
)

var (
	bankCodeRe = regexp.MustCompile(`^(\d{3}|\d{6})$`)
	serial9Re  = regexp.MustCompile(`^\d{9}$`)
	nubanRe    = regexp.MustCompile(`^\d{10}$`)
)

var nubanWeights = [15]int{3, 7, 3, 3, 7, 3, 3, 7, 3, 3, 7, 3, 3, 7, 3}

func padBank(code string) (string, bool) {
	if !bankCodeRe.MatchString(code) {
		return "", false
	}
	return "000000"[:6-len(code)] + code, true
}

// NubanCheckDigit computes the check digit for a 9 digit serial under a 3 or 6 digit bank code.
func NubanCheckDigit(bankCode, serial9 string) (int, error) {
	b, ok := padBank(bankCode)
	if !ok {
		return 0, errors.New("lof: bank code must be 3 or 6 digits")
	}
	if !serial9Re.MatchString(serial9) {
		return 0, errors.New("lof: serial must be 9 digits")
	}
	s := b + serial9
	sum := 0
	for i := 0; i < 15; i++ {
		sum += int(s[i]-'0') * nubanWeights[i]
	}
	return (10 - sum%10) % 10, nil
}

// NubanValid reports whether a 10 digit account number matches its bank code.
func NubanValid(bankCode, account string) bool {
	if !nubanRe.MatchString(account) {
		return false
	}
	d, err := NubanCheckDigit(bankCode, account[:9])
	return err == nil && int(account[9]-'0') == d
}
