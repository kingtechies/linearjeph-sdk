# frozen_string_literal: true

module Linearjeph
  module Lof
    # NUBAN check digits: weights 3,7,3,3,7,3,3,7,3,3,7,3,3,7,3 over the 6 digit bank code plus the 9 digit serial.
    module Nuban
      WEIGHTS = [3, 7, 3, 3, 7, 3, 3, 7, 3, 3, 7, 3, 3, 7, 3].freeze

      module_function

      # Raises Lof::Error when the bank code is not 3 or 6 digits or the serial not 9 digits.
      def check_digit(bank_code, serial9)
        raise Error, "bank code must be 3 or 6 digits" unless bank_code.to_s.match?(/\A(\d{3}|\d{6})\z/)
        raise Error, "serial must be 9 digits" unless serial9.to_s.match?(/\A\d{9}\z/)

        digits = "#{bank_code.to_s.rjust(6, '0')}#{serial9}".each_char.map(&:to_i)
        sum = digits.each_with_index.sum { |d, i| d * WEIGHTS[i] }
        (10 - (sum % 10)) % 10
      end

      # Whether a 10 digit account number matches its bank code.
      def valid?(bank_code, account)
        acct = account.to_s
        return false unless acct.match?(/\A\d{10}\z/)

        acct[9].to_i == check_digit(bank_code, acct[0, 9])
      rescue Error
        false
      end
      alias valid valid?
    end
  end
end
