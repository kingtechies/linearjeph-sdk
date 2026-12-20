package cc.linearjeph.lof;

/** NUBAN check digit: weights 3,7,3,3,7,3,3,7,3,3,7,3,3,7,3 over bank(6)+serial(9). */
public final class Nuban {
    private static final int[] WEIGHTS = {3, 7, 3, 3, 7, 3, 3, 7, 3, 3, 7, 3, 3, 7, 3};

    private Nuban() {}

    private static boolean digits(String s, int... lengths) {
        if (s == null) return false;
        boolean okLen = false;
        for (int l : lengths) if (s.length() == l) okLen = true;
        if (!okLen) return false;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c < '0' || c > '9') return false;
        }
        return true;
    }

    /** Pads a 3-digit bank code to 6 digits; returns null when the code is not 3 or 6 digits. */
    static String padBank(String bankCode) {
        if (!digits(bankCode, 3, 6)) return null;
        return bankCode.length() == 3 ? "000" + bankCode : bankCode;
    }

    /** Computes the check digit for a 9-digit serial. */
    public static int checkDigit(String bankCode, String serial9) {
        String bank = padBank(bankCode);
        if (bank == null) throw new IllegalArgumentException("bank code must be 3 or 6 digits");
        if (!digits(serial9, 9)) throw new IllegalArgumentException("serial must be 9 digits");
        String s = bank + serial9;
        int sum = 0;
        for (int i = 0; i < 15; i++) sum += (s.charAt(i) - '0') * WEIGHTS[i];
        return (10 - sum % 10) % 10;
    }

    /** True when the 10-digit account carries the right check digit for the bank. */
    public static boolean valid(String bankCode, String account) {
        if (padBank(bankCode) == null || !digits(account, 10)) return false;
        return checkDigit(bankCode, account.substring(0, 9)) == account.charAt(9) - '0';
    }
}
