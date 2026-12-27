const express = require("express");
const router = express.Router();

// VULNERABILITY 3 (Flawed Order/Payment Logic):
// Accepts negative quantity or negative price, allowing negative order totals.
router.post("/orders", (req, res) => {
  const quantity = Number(req.body.quantity);
  const price = Number(req.body.price);
  if (Number.isNaN(quantity) || Number.isNaN(price)) {
    return res.status(400).json({ error: "quantity and price must be numbers" });
  }
  const total = quantity * price;
  return res.status(201).json({ status: "created", quantity, price, total });
});

module.exports = router;
