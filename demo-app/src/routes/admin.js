const express = require("express");
const router = express.Router();

const USERS = [
  { id: 1, email: "alice@demo.local", role: "user" },
  { id: 2, email: "admin@demo.local", role: "admin" },
];

// VULNERABILITY 1 (Broken Access Control): No server-side auth/role middleware.
// Only hidden from the UI button on the frontend.
router.get("/admin/users", (req, res) => {
  res.json({ users: USERS });
});

module.exports = router;
