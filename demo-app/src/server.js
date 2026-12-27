const express = require("express");
const { PORT } = require("./config");
const adminRoutes = require("./routes/admin");
const searchRoutes = require("./routes/search");
const orderRoutes = require("./routes/orders");
const uploadRoutes = require("./routes/upload");

const app = express();
app.use(express.json());

app.get("/health", (req, res) => {
  res.json({ status: "ok" });
});

app.get("/", (req, res) => {
  res.type("html").send(`<!doctype html>
<html>
  <head><title>SecShield Demo App</title></head>
  <body>
    <h1>SecShield Demo Shop</h1>
    <p>Intentionally vulnerable benchmark target (sandbox use only).</p>
    <div id="greeting"></div>
    <script>
      // VULNERABILITY 5 (DOM XSS): Unescaped innerHTML sink.
      const name = new URLSearchParams(window.location.search).get("name") || "Guest";
      document.getElementById("greeting").innerHTML = "Welcome, " + name;
    </script>
  </body>
</html>`);
});

// VULNERABILITY 6 (Reflected XSS): Raw query parameter interpolated into HTML.
app.get("/profile", (req, res) => {
  const name = String(req.query.name || "Guest");
  res.type("html").send(`<!doctype html><html><body><h1>Profile: ${name}</h1></body></html>`);
});

app.use("/api", adminRoutes);
app.use("/api", searchRoutes);
app.use("/api", orderRoutes);
app.use("/api", uploadRoutes);

app.listen(PORT, "0.0.0.0", () => {
  console.log(`SecShield demo-app listening on port ${PORT}`);
});
