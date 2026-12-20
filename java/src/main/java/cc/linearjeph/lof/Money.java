package cc.linearjeph.lof;

import java.math.BigInteger;

/** Integer kobo helpers. Never a float. All arithmetic is overflow-checked. */
public final class Money {
    private Money() {}

    private static boolean isDigit(char c) { return c >= '0' && c <= '9'; }

    /** Parses "-?(0|[1-9]\d{0,15})(\.\d{1,2})?" to kobo. Rejects floats, exponents, commas. */
    public static long parse(String text) {
        if (text == null) throw new IllegalArgumentException("invalid amount");
        int i = 0, n = text.length();
        boolean neg = false;
        if (i < n && text.charAt(i) == '-') { neg = true; i++; }
        int start = i;
        while (i < n && isDigit(text.charAt(i))) i++;
        int intLen = i - start;
        if (intLen == 0 || intLen > 16) throw new IllegalArgumentException("invalid amount");
        if (intLen > 1 && text.charAt(start) == '0') throw new IllegalArgumentException("invalid amount");
        long whole = Long.parseLong(text.substring(start, i));
        long frac = 0;
        if (i < n) {
            if (text.charAt(i) != '.') throw new IllegalArgumentException("invalid amount");
            i++;
            int fs = i;
            while (i < n && isDigit(text.charAt(i))) i++;
            int fl = i - fs;
            if (i != n || fl < 1 || fl > 2) throw new IllegalArgumentException("invalid amount");
            frac = Long.parseLong(text.substring(fs, i));
            if (fl == 1) frac *= 10;
        }
        long kobo = Math.addExact(Math.multiplyExact(whole, 100L), frac);
        return neg ? -kobo : kobo;
    }

    /** Formats kobo as "12.30". */
    public static String format(long kobo) {
        boolean neg = kobo < 0;
        long q = kobo / 100;
        long r = kobo % 100;
        if (neg) { q = -q; r = -r; }
        return (neg ? "-" : "") + q + "." + (r < 10 ? "0" : "") + r;
    }

    public static long add(long a, long b) { return Math.addExact(a, b); }

    public static long sub(long a, long b) { return Math.subtractExact(a, b); }

    public static long mul(long a, long k) { return Math.multiplyExact(a, k); }

    /** Largest-remainder split; ties go to the lower index. The parts always sum to total. */
    public static long[] allocate(long total, long[] ratios) {
        if (total < 0) throw new IllegalArgumentException("total must be >= 0");
        if (ratios == null || ratios.length == 0) throw new IllegalArgumentException("ratios required");
        BigInteger sum = BigInteger.ZERO;
        for (long r : ratios) {
            if (r < 0) throw new IllegalArgumentException("ratios must be >= 0");
            sum = sum.add(BigInteger.valueOf(r));
        }
        if (sum.signum() == 0) throw new IllegalArgumentException("ratios must not all be zero");
        int n = ratios.length;
        long[] parts = new long[n];
        BigInteger[] rem = new BigInteger[n];
        BigInteger bt = BigInteger.valueOf(total);
        long allocated = 0;
        for (int i = 0; i < n; i++) {
            BigInteger[] qr = bt.multiply(BigInteger.valueOf(ratios[i])).divideAndRemainder(sum);
            parts[i] = qr[0].longValueExact();
            rem[i] = qr[1];
            allocated += parts[i];
        }
        long left = total - allocated;
        while (left > 0) {
            int best = -1;
            for (int i = 0; i < n; i++) {
                if (best < 0 || rem[i].compareTo(rem[best]) > 0) best = i;
            }
            parts[best]++;
            rem[best] = BigInteger.valueOf(-1);
            left--;
        }
        return parts;
    }

    /** Fee in basis points, half-up: (amount*bps+5000) floor-div 10000. */
    public static long feeBps(long amountKobo, long bps) {
        if (amountKobo < 0 || bps < 0) throw new IllegalArgumentException("amount and bps must be >= 0");
        return Math.floorDiv(Math.addExact(Math.multiplyExact(amountKobo, bps), 5000L), 10000L);
    }
}
