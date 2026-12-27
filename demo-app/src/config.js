// DELIBERATELY VULNERABLE BENCHMARK CONFIG (not a real credential).
const DEMO_API_KEY = "demo-hardcoded-api-key-not-real-9876543210";

module.exports = {
  PORT: Number(process.env.PORT || 3000),
  DEMO_API_KEY,
};
