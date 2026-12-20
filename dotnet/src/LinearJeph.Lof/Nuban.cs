namespace LinearJeph.Lof;

/// <summary>NUBAN check digit: weights 3,7,3,3,7,3,3,7,3,3,7,3,3,7,3 over bank(6)+serial(9).</summary>
public static class Nuban
{
    private static readonly int[] Weights = { 3, 7, 3, 3, 7, 3, 3, 7, 3, 3, 7, 3, 3, 7, 3 };

    private static bool Digits(string? s, params int[] lengths)
    {
        if (s is null || Array.IndexOf(lengths, s.Length) < 0) return false;
        foreach (var c in s) if (c < '0' || c > '9') return false;
        return true;
    }

    /// <summary>Pads a 3-digit bank code to 6 digits; null when the code is not 3 or 6 digits.</summary>
    public static string? PadBank(string? bankCode)
    {
        if (!Digits(bankCode, 3, 6)) return null;
        return bankCode!.Length == 3 ? "000" + bankCode : bankCode;
    }

    public static int CheckDigit(string bankCode, string serial9)
    {
        var bank = PadBank(bankCode) ?? throw new ArgumentException("bank code must be 3 or 6 digits");
        if (!Digits(serial9, 9)) throw new ArgumentException("serial must be 9 digits");
        var s = bank + serial9;
        var sum = 0;
        for (var i = 0; i < 15; i++) sum += (s[i] - '0') * Weights[i];
        return (10 - sum % 10) % 10;
    }

    public static bool Valid(string? bankCode, string? account)
    {
        if (PadBank(bankCode) is null || !Digits(account, 10)) return false;
        return CheckDigit(bankCode!, account![..9]) == account[9] - '0';
    }
}
