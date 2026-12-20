package lof

import (
	"database/sql/driver"
	"errors"
	"fmt"
	"strconv"
)

// Kobo is an amount in integer kobo for database/sql. It scans only integers: a driver that hands back float32/float64
// (a DOUBLE or FLOAT column, a NUMERIC read as a float, SQLite REAL) is refused with ErrMoneyFloat instead of silently
// rounding money. Text and bytes must be plain optionally signed digits ("12345"); "123.45" is refused. It writes as an
// int64 and plugs into sql.Rows.Scan and sql.Named alike:
//
//	var bal lof.Kobo
//	err := db.QueryRow("SELECT balance_kobo FROM accounts WHERE id=$1", id).Scan(&bal)
type Kobo int64

// ErrMoneyFloat is returned when the database returned a floating point or fractional value for money.
var ErrMoneyFloat = errors.New("lof: refusing a floating point or fractional amount; store money as integer kobo")

// Scan implements sql.Scanner.
func (k *Kobo) Scan(src any) error {
	switch v := src.(type) {
	case int64:
		*k = Kobo(v)
	case int:
		*k = Kobo(v)
	case int32:
		*k = Kobo(v)
	case float32, float64:
		return ErrMoneyFloat
	case []byte:
		return k.scanText(string(v))
	case string:
		return k.scanText(v)
	case nil:
		return errors.New("lof: NULL amount (use NullKobo for nullable columns)")
	default:
		return fmt.Errorf("lof: cannot scan %T into Kobo", src)
	}
	return nil
}

func (k *Kobo) scanText(s string) error {
	if s == "" {
		return errors.New("lof: empty amount")
	}
	for i, r := range s {
		if r >= '0' && r <= '9' || i == 0 && (r == '-' || r == '+') {
			continue
		}
		if r == '.' || r == 'e' || r == 'E' {
			return ErrMoneyFloat
		}
		return errors.New("lof: amount is not an integer")
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return errors.New("lof: amount does not fit in 64 bits")
	}
	*k = Kobo(n)
	return nil
}

// Value implements driver.Valuer.
func (k Kobo) Value() (driver.Value, error) { return int64(k), nil }

// Int64 returns the amount as int64 kobo.
func (k Kobo) Int64() int64 { return int64(k) }

// String formats the amount as naira with two decimals ("12.30"), using integer maths.
func (k Kobo) String() string { return FormatMoney(int64(k)) }

// NullKobo is a nullable Kobo column.
type NullKobo struct {
	Kobo  Kobo
	Valid bool
}

// Scan implements sql.Scanner.
func (n *NullKobo) Scan(src any) error {
	if src == nil {
		n.Kobo, n.Valid = 0, false
		return nil
	}
	n.Valid = true
	return n.Kobo.Scan(src)
}

// Value implements driver.Valuer.
func (n NullKobo) Value() (driver.Value, error) {
	if !n.Valid {
		return nil, nil
	}
	return int64(n.Kobo), nil
}
