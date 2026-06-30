const nextConfig = {
  basePath: process.env.FRONTEND_BASE_PATH || "",
  output: "standalone",
  trailingSlash: true,
}

module.exports = nextConfig
