# frozen_string_literal: true

module Linearjeph
  module Lof
    # Money is Integer kobo everywhere. Floats are rejected (a Float amount is a bug, not a number to round) and every
    # result is kept inside the int64 range so the same amounts work in every LOF SDK; leaving it raises OverflowError.
    module Money
      MAX = (2**63) - 1
      MIN = -(2**63)
      PATTERN = /\A(-?)(0|[1-9][0-9]{0,15})(?:\.([0-9]{1,2}))?\z/

      module_function

      # "12.30" to 1230. Rejects floats in scientific form, commas, spaces and more than two decimals.
      def parse(text)
        raise Error, "money text must be a String" unless text.is_a?(String)

        m = PATTERN.match(text) or raise Error, "not a money amount: #{text.inspect}"
        kobo = "#{m[2]}#{(m[3] || '').ljust(2, '0')}".to_i
        m[1] == "-" ? -kobo : kobo
      end

      # 1230 to "12.30".
      def format(kobo)
        check!(kobo)
        sign = kobo.negative? ? "-" : ""
        u = kobo.abs
        "#{sign}#{u / 100}.#{(u % 100).to_s.rjust(2, '0')}"
      end

      # Checked a + b.
      def add(a, b) = fit(check!(a) + check!(b))

      # Checked a - b.
      def sub(a, b) = fit(check!(a) - check!(b))

      # Splits +total+ across +ratios+ by the largest remainder method; ties go to the lower index. The parts add up to
      # +total+ exactly. Ratios must be non-negative Integers and not all zero.
      def allocate(total, ratios)
        check!(total)
        raise Error, "allocate needs at least one ratio" if !ratios.is_a?(Array) || ratios.empty?
        raise Error, "ratios must be non-negative integers" unless ratios.all? { |r| r.is_a?(Integer) && r >= 0 }

        sum = ratios.sum
        raise Error, "ratios must not all be zero" if sum.zero?

        abs = total.abs
        parts = ratios.map { |r| (abs * r) / sum }
        rems = ratios.map { |r| (abs * r) % sum }
        (abs - parts.sum).times do
          best = rems.each_with_index.max_by { |rem, i| [rem, -i] }[1]
          parts[best] += 1
          rems[best] = -1
        end
        parts.map { |p| total.negative? ? -p : p }
      end

      # amount * bps / 10000 rounded half up: (amount * bps + 5000) / 10000. Amount and bps must not be negative.
      def fee_bps(amount_kobo, bps)
        check!(amount_kobo)
        check!(bps)
        raise Error, "amount and bps must not be negative" if amount_kobo.negative? || bps.negative?

        fit(((amount_kobo * bps) + 5000) / 10_000)
      end

      def check!(n)
        raise Error, "money must be an Integer number of kobo, not #{n.class}" unless n.is_a?(Integer)

        fit(n)
      end

      def fit(n)
        raise OverflowError, "money overflow" if n > MAX || n < MIN

        n
      end
    end
  end
end
