package cc.linearjeph.lof;

import java.math.BigDecimal;
import java.math.BigInteger;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;

/**
 * JDBC helpers that keep money as integer kobo and refuse floating point at the boundary. There is no overload
 * taking a {@code double} or {@code float} that works: calling it throws, so a float cannot slip in through a
 * widening conversion. Reads refuse FLOAT/DOUBLE/REAL columns and fractional DECIMALs.
 */
public final class MoneyJdbc {
    private MoneyJdbc() {}

    public static void setKobo(PreparedStatement ps, int index, long kobo) throws SQLException { ps.setLong(index, kobo); }

    /** Accepts Long, Integer, Short, Byte, BigInteger (in long range) and whole BigDecimals; refuses everything else. */
    public static void setKobo(PreparedStatement ps, int index, Object value) throws SQLException {
        ps.setLong(index, toKobo(value));
    }

    /** Always throws: kobo is never a double. Exists so the compiler cannot widen a double into the long overload. */
    public static void setKobo(PreparedStatement ps, int index, double value) {
        throw new IllegalArgumentException("money must be integer kobo, not a floating point number");
    }

    /** Always throws, see {@link #setKobo(PreparedStatement, int, double)}. */
    public static void setKobo(PreparedStatement ps, int index, float value) {
        throw new IllegalArgumentException("money must be integer kobo, not a floating point number");
    }

    public static long getKobo(ResultSet rs, String column) throws SQLException {
        Object o = rs.getObject(column);
        if (o == null) throw new IllegalStateException("money column " + column + " is NULL");
        return toKobo(o);
    }

    public static long getKobo(ResultSet rs, int index) throws SQLException {
        Object o = rs.getObject(index);
        if (o == null) throw new IllegalStateException("money column " + index + " is NULL");
        return toKobo(o);
    }

    /** Converts a driver value to kobo or throws IllegalArgumentException. */
    public static long toKobo(Object o) {
        if (o instanceof Long || o instanceof Integer || o instanceof Short || o instanceof Byte) return ((Number) o).longValue();
        if (o instanceof BigInteger) {
            try {
                return ((BigInteger) o).longValueExact();
            } catch (ArithmeticException e) {
                throw new IllegalArgumentException("kobo out of range");
            }
        }
        if (o instanceof BigDecimal) {
            try {
                return ((BigDecimal) o).longValueExact();
            } catch (ArithmeticException e) {
                throw new IllegalArgumentException("kobo must be a whole number");
            }
        }
        if (o instanceof Double || o instanceof Float) {
            throw new IllegalArgumentException("money must be integer kobo, not a floating point number");
        }
        throw new IllegalArgumentException("not an integer kobo value: " + (o == null ? "null" : o.getClass().getSimpleName()));
    }
}
