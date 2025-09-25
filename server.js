const express = require("express");
const jwt = require("jsonwebtoken");
const bodyParser = require("body-parser");
const db = require("./database");

const app = express();
app.use(bodyParser.json());

const SECRET_KEY = "rahasia-super-aman";

// REGISTER
app.post("/register", (req, res) => {
  const { username, password } = req.body;

  db.get("SELECT * FROM users WHERE username = ?", [username], (err, row) => {
    if (row) {
      return res.status(400).json({ message: "User sudah ada!" });
    }

    db.run("INSERT INTO users (username, password) VALUES (?, ?)", [username, password], function(err) {
      if (err) return res.status(500).json({ message: "Error saat register" });
      res.json({ message: "Registrasi berhasil", userId: this.lastID });
    });
  });
});

// LOGIN
app.post("/login", (req, res) => {
  const { username, password } = req.body;

  db.get("SELECT * FROM users WHERE username = ? AND password = ?", [username, password], (err, row) => {
    if (!row) {
      return res.status(401).json({ message: "Username atau password salah!" });
    }

    const token = jwt.sign({ username }, SECRET_KEY, { expiresIn: "1h" });
    res.json({ token });
  });
});

// Middleware cek token
function verifyToken(req, res, next) {
  const authHeader = req.headers["authorization"];
  const token = authHeader && authHeader.split(" ")[1];

  if (!token) return res.status(403).json({ message: "Token tidak ada!" });

  jwt.verify(token, SECRET_KEY, (err, user) => {
    if (err) return res.status(403).json({ message: "Token tidak valid!" });
    req.user = user;
    next();
  });
}

// Endpoint private
app.get("/profile", verifyToken, (req, res) => {
  db.get("SELECT id, username FROM users WHERE username = ?", [req.user.username], (err, row) => {
    if (!row) return res.status(404).json({ message: "User tidak ditemukan!" });
    res.json({
      message: "Ini data rahasia!",
      user: row
    });
  });
});

app.listen(3000, () => console.log("Server jalan di http://localhost:3000"));
