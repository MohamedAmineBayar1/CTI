const express = require("express");
const cors = require("cors");
const dotenv = require("dotenv");

const apiRoutes = require("./routes/api");

dotenv.config();

const app = express();
app.use(cors());
app.use(express.json({ limit: "50mb", extended: true }));

// Proxies all /api/* calls to the Python AI engine with caching.
app.use("/api", apiRoutes);

// Starts backend on port 3001.
const PORT = 3001;
app.listen(PORT, () => {
  // Intentionally no startup logs; errors are handled by routes.
});

