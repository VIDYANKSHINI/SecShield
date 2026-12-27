const express = require("express");
const router = express.Router();

// VULNERABILITY 4 (Insecure File Upload):
// No extension or MIME allowlist and accepts unsanitized filenames.
router.post("/upload", (req, res) => {
  const filename = String(req.body.filename || "file.txt");
  const contentType = String(req.body.contentType || "application/octet-stream");
  return res.status(201).json({
    accepted: true,
    stored_as: `/uploads/${filename}`,
    contentType,
  });
});

module.exports = router;
