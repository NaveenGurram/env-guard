// ⚠️ This file demonstrates env-guard secret detection.
// Open it in Zed with the env-guard extension installed to see inline warnings.

// --- AWS (ERROR) ---
const AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLEQ";
const aws_secret_access_key = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY1";

// --- AI Provider Keys (ERROR) ---
const OPENAI_API_KEY = "sk-proj-aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789AbCdEfGhIjKlMnOpQrStUvWxYz0123456789aBcDeFgHi";
const ANTHROPIC_API_KEY = "sk-ant-api03-aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789AbCdEfGhIjKlMnOpQrStUvWxYz0123456789aBcDeFgHiJkLmNoP";
const GEMINI_API_KEY = "AIzaSyA1B2C3D4E5F6G7H8I9J0K1L2M3N4O5P6Q";

// --- Source Control & Platform Tokens (ERROR) ---
const GITHUB_TOKEN = "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefgh";
const HF_TOKEN = "hf_AABBCCDDEEFFGGHHIIJJKKLLMMNNOOPP00";
const REPLICATE_TOKEN = "r8_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijk";

// --- Private Keys (ERROR) ---
// -----BEGIN RSA PRIVATE KEY-----
// MIIEpAIBAAKCAQEA0Z3VS5JJcds3xfn/ygWyF...
// -----END RSA PRIVATE KEY-----

// --- Generic Patterns (WARNING) ---
const config = {
  api_key: "sk-my-super-secret-api-key-value",
  password: "hunter2isnotasecurepassword",
  token: "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
};

// --- Safe Values (NO warnings expected) ---
const DATABASE_HOST = "localhost";
const PORT = 3000;
const DEBUG = true;
const APP_NAME = "my-app";
const VERSION = "1.0.0";
