const argon2 = require("argon2");
async function hashPin(pin) {
  return argon2.hash(pin, { type: argon2.argon2id });
}
module.exports = { hashPin };
