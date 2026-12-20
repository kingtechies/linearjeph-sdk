CREATE TABLE wallets (
  id BIGINT PRIMARY KEY,
  owner TEXT NOT NULL,
  balance FLOAT NOT NULL DEFAULT 0,
  fee_total DOUBLE PRECISION,
  loyalty_ratio FLOAT
);
ALTER TABLE payments ADD COLUMN amount REAL;
