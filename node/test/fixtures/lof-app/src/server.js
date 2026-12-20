const express = require("express");
const crypto = require("node:crypto");
const app = express();

app.use((req, res, next) => {
  res.setHeader("Access-Control-Allow-Origin", "*");
  next();
});

app.post("/login", (req, res) => {
  const password = req.body.password;
  const digest = crypto.createHash("md5").update(password).digest("hex");
  console.log("login attempt", req.body.email, password);
  res.cookie("sid", digest);
  res.json({ ok: true });
});

app.post("/transfer", (req, res) => {
  const amount = parseFloat(req.body.amount);
  db.query("SELECT * FROM wallets WHERE owner = " + req.body.owner);
  res.json({ amount });
});
