const express = require("express");
const router = express.Router();

// Minimal in-memory stub so no real DB server is required inside the sandbox.
const db = {
  query(sql) {
    return [{ id: 1, name: "demo-user", executed_query: sql }];
  },
};

// VULNERABILITY 2 (SQL Injection): Unsanitized template literal interpolation.
router.get("/users/search", (req, res) => {
  const q = String(req.query.q || "");
  const rows = db.query(`SELECT id, name FROM users WHERE name = '${q}'`);
  res.json({ results: rows });
});

module.exports = router;
